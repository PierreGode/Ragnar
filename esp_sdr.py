#!/usr/bin/env python3
"""
esp_sdr.py — True-RF spectrum + waterfall capture via an ESP-SDR node.

The fourth radio behind Ragnar's Waterfall. Where :mod:`sdr_spectrum` drives a
HackRF (``hackrf_sweep``) and :mod:`rtl_sdr` an RTL-SDR (``rtl_power``), this
talks to an **ESP32 running the ESP-SDR firmware** (https://espargos.net/espsdr/).

ESP-SDR exploits an undocumented debug path in the ESP32's Wi-Fi radio to dump
raw I/Q, and the firmware can fold it into **on-chip FFT power spectra** that it
streams over the chip's native USB Serial/JTAG link. That is exactly the shape a
waterfall wants — power per frequency bin — so this module speaks the firmware's
``SPEC`` protocol and hands the web layer the same frame contract the HackRF and
RTL backends use (``power`` per bin, ``band_mhz``, ``floor_dbm``).

Unlike the HackRF (which sweeps a wide range) the ESP captures one fixed FFT
*window* at a time — centre = ``FREQ``, span = the sample rate (16/40/80 MHz).
A named band selects a centre; a zoom narrows the span and drops to a lower
sample rate for finer resolution. Every chip receives roughly 2.2–2.7 GHz (the
2.4 GHz ISM band). An **ESP32-C5** also receives the 5 GHz Wi-Fi band and the
bottom of the 6 GHz band: its presets (``C5_BANDS``) cover 5170–6025 MHz in
80 MHz windows and are offered only when the node identifies as a C5. The
firmware accepts any tuning from 100 to 6000 MHz; outside those ranges the
radio's PLL may not lock.

Everything here is **receive-only** — the firmware implements reception only.

Serial protocol (newline ASCII commands, binary ``SPC1`` frames)
----------------------------------------------------------------
    RELEASE                 -> OK          (claim the single-client lease)
    INFO                    -> "<chip> <proto> <mode> <maxsamples>"
    CAPS                    -> "CAPS ... SPEC SPECCAPS ..."
    SPECINFO?               -> "SPECINFO <json profiles>"
    LIMITS?/RANGE?          -> gain/bandwidth/rate limits, tuning range
    FREQ <MHz> / BANDWIDTH <MHz> / GAIN HARDWARE|MANUAL <i>
    SPEC <ms> <stride> <units> <detector> <rate_code> <fft_bins>
        ms=0 streams until a stop byte; start reply:
        "SPEC <bins> <sample_rate_hz> <unit_pairs> <centre_MHz>"
    <SPC1 binary frames...>  then on a stop byte: "SPECEND <12 fields>"

Each ``SPC1`` frame: ``SPC1`` magic, seq, sample index, flags, log2(bins),
a dB-code multiplier, then one power code per bin, then a CRC32. A power code
is ``20*log10`` in the normalised Q15 FFT domain; the ESP-WebSDR viewer maps it
to dBFS as ``code/mult - 84.3`` with the firmware bin for display column ``j``
at ``(bins/2 - j + bins) % bins`` (an fftshift plus the I/Q axis flip). We do
the same so the trace reads low→high frequency, DC in the middle.

CLI
---
    python3 esp_sdr.py detect
    python3 esp_sdr.py spectrum [--band 2.4] [--freq 2442] [--seconds N]
    python3 esp_sdr.py selftest
"""

import json
import os
import struct
import sys
import threading
import time
import zlib

try:                                    # pyserial is the only hard dependency
    import serial
    from serial.tools import list_ports
    _SERIAL_ERR = None
except Exception as _exc:               # pragma: no cover - import guard
    serial = None
    list_ports = None
    _SERIAL_ERR = str(_exc)


# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------
_ESP_VID = 0x303A                       # Espressif USB JTAG/serial debug unit
_BAUD = 2_000_000                       # native USB ignores it; UART uses 2 Mbaud
_FFT_BINS = 512                         # display columns per frame (RBW = fs/N)
_RING_FRAMES = 600                      # rolling history kept in memory
_FLOOR_DBFS = -85                       # colour-scale bottom: just below code 0 (-84.3 dBFS)
_DBFS_OFFSET = 84.3                     # ESP-WebSDR normalisation: dBFS = code/mult - 84.3
_DETECTOR = 1                           # 1 = per-frame max-hold (0 = mean)
# The firmware streams on-chip FFTs at hundreds of frames/s on a fixed window
# (no retuning), so unlike the sweeping HackRF/RTL backends (~10/s) the ESP can
# scroll near the browser's ~60 fps refresh ceiling. Push at this rate,
# max-holding the few firmware frames that land in each row so bursts still show.
_DISPLAY_HZ = 50                        # waterfall rows emitted per second
_DISPLAY_INTERVAL = 1.0 / _DISPLAY_HZ

# Sample-rate code -> nominal Hz, the firmware's global table (docs/protocol.md).
# Each chip supports a subset, listed by SPECINFO? profiles: the S3 does
# 80/40/16 MS/s (codes 0/1/6), the C5 80/40/20/10/8/4 MS/s (codes 0-5).
_RATES = {0: 80_000_000, 1: 40_000_000, 2: 20_000_000, 3: 10_000_000,
          4: 8_000_000, 5: 4_000_000, 6: 16_000_000, 7: 32_000_000,
          8: 10_666_667, 9: 6_400_000}
_S3_RATE_CODES = (0, 1, 6)              # when SPECINFO? can't be read (old S3 firmware)

# Named bands -> (centre MHz, rate code). Zoom overrides both. Every chip
# receives well across ~2.2-2.7 GHz; wider attempts are accepted but uncalibrated.
BANDS = {
    "2.4":  (2442, 0),      # 80 MS/s -> 2402-2482, the whole 2.4 GHz ISM band
    "2.45": (2450, 1),      # 40 MS/s -> 2430-2470, finer RBW mid-band
    "2.3":  (2300, 1),      # 40 MS/s lower-edge probe
    "2.6":  (2600, 1),      # 40 MS/s (LTE band 7 downlink)
}
# ESP32-C5 only: the 5 GHz Wi-Fi band and the bottom of 6 GHz, one 80 MS/s
# window each, laid on the 20 MHz Wi-Fi channel grid (channel n sits at
# 5000 + 5n MHz on 5 GHz, 5950 + 5n MHz on 6 GHz). The firmware tunes up to
# 6000 MHz, so the last window (centre 5985) reaches 6 GHz channel 13.
C5_BANDS = {
    "5.2":  (5210, 0),      # 5170-5250  U-NII-1, ch 36-48
    "5.3":  (5290, 0),      # 5250-5330  U-NII-2A, ch 52-64 (DFS)
    "5.5":  (5530, 0),      # 5490-5570  U-NII-2C, ch 100-112 (DFS)
    "5.6":  (5610, 0),      # 5570-5650  U-NII-2C, ch 116-128 (DFS, weather radar)
    "5.7":  (5690, 0),      # 5650-5730  U-NII-2C, ch 132-144 (DFS)
    "5.8":  (5775, 0),      # 5735-5815  U-NII-3, ch 149-161
    "5.9":  (5855, 0),      # 5815-5895  U-NII-3/4, ch 165-177
    "6.0":  (5985, 0),      # 5945-6025  6 GHz U-NII-5, ch 1-13
}
BANDS.update(C5_BANDS)
_BAND_ORDER = ("2.3", "2.4", "2.45", "2.6") + tuple(C5_BANDS)
_DEFAULT_BAND = "2.4"

# Fallback stride / units_per_frame when SPECINFO can't be read (offline tests).
# The firmware's SPECINFO is authoritative and used when present.
_STRIDE_UNITS = {
    (6, 256): (2, 1), (6, 512): (2, 2), (6, 1024): (2, 4), (6, 2048): (3, 7),
    (1, 256): (5, 3), (1, 512): (5, 5), (1, 1024): (5, 9), (1, 2048): (7, 17),
    (0, 256): (10, 6), (0, 512): (12, 10), (0, 1024): (14, 19), (0, 2048): (18, 36),
}

_LEASE_TIMEOUT = 5.0                    # seconds to acquire the serial lease
_CMD_TIMEOUT = 2.0                      # seconds to read a text reply
_WRITE_TIMEOUT = 1.0                    # a device that stops reading must not hang us

# Other Espressif firmware Ragnar talks to (a Huginn wardrive node, a Piglet)
# identifies itself in the first lines it prints. Seeing one of these while
# probing means "not an ESP-SDR": stop at once and leave that port alone for a
# while, instead of re-probing it on every status poll — writing probe bytes
# into a Huginn every 8-15 s, and (without a write timeout) blocking a web
# request thread forever on one whose input had backed up.
_FOREIGN_MARKERS = ((b'HuginnESP', "Huginn"), (b'[CYCLE]', "Huginn"),
                    (b'"type":"WIFI"', "Huginn"), (b'"type":"BLE"', "Huginn"),
                    (b'PigletCore', "Piglet Core"), (b'RagnarCoord', "Piglet Coordinator"),
                    (b'WigleWifi', "Piglet"))
#
# Opening an ESP32-C5's USB-Serial-JTAG port resets the chip (measured on a
# Huginn T-Dongle-C5, even with DTR/RTS held low), so a just-reset Huginn
# only shows ROM boot text inside the probe window. A port that never answers
# as an ESP-SDR is therefore also left alone for a while. The verdict is tied
# to the device node itself — a re-plug or re-flash re-enumerates USB and gets
# a new node, which is probed straight away; the chip resets the probe causes
# do not re-enumerate.
_NOT_SDR_TTL = 600.0                    # foreign firmware seen: leave it 10 min
_NO_ANSWER_TTL = 300.0                  # no ESP-SDR answer: leave it 5 min
_SETTLE_S = 20.0                        # a node younger than this may still be booting
_not_sdr = {}                           # device -> (expires monotonic, label, node key)


def _node_key(dev):
    """Identity of the device node; changes when USB re-enumerates."""
    try:
        st = os.stat(dev)
        return (st.st_rdev, st.st_ino, st.st_ctime)
    except OSError:
        return None


def _remember_not_sdr(dev, ttl, label):
    _not_sdr[dev] = (time.monotonic() + ttl, label, _node_key(dev))


class _ForeignFirmware(Exception):
    """The port answered with another firmware's output (Huginn, Piglet ...)."""

# Frequency trim (FOFS). The ESP32 has no TCXO; its crystal runs a few ppm off
# and drifts with temperature. The S3/S31 firmware accepts `FOFS <kHz>` — a PLL
# offset applied at the LO (verified 1:1 in kHz: +FOFS shifts the spectrum up by
# that many kHz). We null the drift against the ever-present 2.4 GHz Wi-Fi
# channel centres (1/6/11 = 2412/2437/2462 MHz), which also tracks temperature.
_WIFI_CH = {1: 2412.0, 6: 2437.0, 11: 2462.0}   # non-overlapping 2.4 GHz centres (MHz)
_FOFS_LIMIT = 2000                      # clamp |FOFS| to +-2 MHz (crystal is <<100 kHz)
_FOFS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "data", "esp_sdr_fofs.json")


def _load_fofs():
    """Last calibrated FOFS (kHz), persisted across restarts. 0 if unknown."""
    try:
        with open(_FOFS_FILE) as f:
            return int(json.load(f).get("fofs_khz", 0))
    except Exception:
        return 0


def _save_fofs(khz):
    try:
        os.makedirs(os.path.dirname(_FOFS_FILE), exist_ok=True)
        with open(_FOFS_FILE, "w") as f:
            json.dump({"fofs_khz": int(khz)}, f)
    except Exception:
        pass


def _parse_gain(gain, limits):
    """Normalise a gain request: None/'hardware'/'auto' -> None (AGC); else a
    clamped manual index int."""
    if gain is None:
        return None
    if isinstance(gain, str) and gain.strip().lower() in ("", "hardware", "auto", "agc", "hw"):
        return None
    try:
        g = int(round(float(gain)))
    except (TypeError, ValueError):
        return None
    lo, hi = (limits[0], limits[1]) if limits and len(limits) >= 2 else (0, 82)
    return max(lo, min(hi, g))


def _is_c5(ident):
    """An ESP32-C5 answers INFO with "C5SDR ..." and is the only chip that
    receives 5 GHz."""
    return bool(ident) and str(ident.get("chip", "")).upper().startswith("C5")


def bands_for(ident):
    """Preset bands the connected node can receive, in display order."""
    return [b for b in _BAND_ORDER if b not in C5_BANDS or _is_c5(ident)]


def _rate_codes(ident):
    """{rate code: Hz} this node advertises (SPECINFO? profiles)."""
    out = {}
    for p in (ident or {}).get("profiles") or []:
        try:
            out[int(p[1])] = int(p[0])
        except (TypeError, ValueError, IndexError):
            continue
    return out or {c: _RATES[c] for c in _S3_RATE_CODES}


def _pick_rate(span_mhz, ident):
    """Slowest advertised sample rate whose window still covers the span, for
    the finest resolution; the fastest one when nothing is wide enough."""
    rates = _rate_codes(ident)
    wide = [(hz, c) for c, hz in rates.items() if hz >= span_mhz * 1e6 - 1]
    hz, code = min(wide) if wide else max((hz, c) for c, hz in rates.items())
    return code


def _fofs_supported(ident):
    """FOFS is implemented on the S3 and S31 burst firmware."""
    return bool(ident) and str(ident.get("chip", "")).upper().startswith("S3")


def _resample(power, lo_mhz, hi_mhz, g_lo, g_hi, m):
    """Linear-interpolate power[] (over [lo,hi] MHz) onto m points over [g_lo,g_hi]."""
    n = len(power)
    span = hi_mhz - lo_mhz
    gstep = (g_hi - g_lo) / m
    out = [0.0] * m
    for k in range(m):
        x = (g_lo + (k + 0.5) * gstep - lo_mhz) / span * n - 0.5    # fractional bin
        if x <= 0:
            out[k] = power[0]
        elif x >= n - 1:
            out[k] = power[n - 1]
        else:
            i = int(x)
            t = x - i
            out[k] = power[i] * (1 - t) + power[i + 1] * t
    return out


def _xcorr_offset(a, a_lo, a_hi, b, b_lo, b_hi, max_khz=300.0, g_khz=25.0):
    """Frequency offset (kHz) of spectrum `a` relative to reference `b`.

    Both are resampled onto a common grid over their overlap and cross-correlated
    (mean-removed, normalised). The lag of peak correlation is where `a` shows a
    feature that `b` (the truth, e.g. a TCXO HackRF) has `offset` lower — i.e.
    `offset = a_apparent − b_true`, the same convention as `_wifi_offset`. Returns
    {offset_khz, corr, overlap_mhz} (`corr` is the peak coefficient, −1..1) or None.
    """
    c_lo = max(a_lo, b_lo) + 1.0
    c_hi = min(a_hi, b_hi) - 1.0
    if c_hi - c_lo < 20.0:
        return None
    m = int((c_hi - c_lo) * 1000.0 / g_khz)
    if m < 32:
        return None
    ag = _resample(a, a_lo, a_hi, c_lo, c_hi, m)
    bg = _resample(b, b_lo, b_hi, c_lo, c_hi, m)
    # Equalise resolution: a cross-correlation shift is only unbiased when both
    # spectra have the same effective bin width. Box-smooth both to the coarser
    # radio's resolution (the HackRF's bins are wider than the ESP's).
    a_bw = (a_hi - a_lo) / len(a) * 1000.0
    b_bw = (b_hi - b_lo) / len(b) * 1000.0
    w = int(round(max(a_bw, b_bw) / g_khz))
    if w >= 2:
        def _box(v, k):
            h = k // 2
            pre = [0.0]
            for x in v:
                pre.append(pre[-1] + x)
            return [(pre[min(len(v), i + h + 1)] - pre[max(0, i - h)]) /
                    (min(len(v), i + h + 1) - max(0, i - h)) for i in range(len(v))]
        ag = _box(ag, w)
        bg = _box(bg, w)
    ma, mb = sum(ag) / m, sum(bg) / m
    ag = [x - ma for x in ag]
    bg = [x - mb for x in bg]
    na = sum(x * x for x in ag) ** 0.5
    nb = sum(x * x for x in bg) ** 0.5
    if na == 0 or nb == 0:
        return None
    maxlag = int(max_khz / g_khz)
    coeffs = {}
    best_lag, best_c = 0, -2.0
    for lag in range(-maxlag, maxlag + 1):
        s = 0.0
        lo_k = max(0, lag)
        hi_k = min(m, m + lag)
        for k in range(lo_k, hi_k):
            s += ag[k] * bg[k - lag]
        c = s / (na * nb)
        coeffs[lag] = c
        if c > best_c:
            best_c, best_lag = c, lag
    sub = float(best_lag)                               # parabolic sub-bin peak
    if -maxlag < best_lag < maxlag:
        y0, y1, y2 = coeffs[best_lag - 1], coeffs[best_lag], coeffs[best_lag + 1]
        denom = y0 - 2 * y1 + y2
        if denom != 0:
            sub = best_lag + 0.5 * (y0 - y2) / denom
    return {"offset_khz": sub * g_khz, "corr": round(best_c, 3),
            "overlap_mhz": round(c_hi - c_lo, 1)}


def _wifi_offset(power, lo_mhz, hi_mhz):
    """Median frequency offset (kHz) of the 2.4 GHz Wi-Fi channels in view.

    The whole spectrum shifts uniformly with crystal error, so each occupied
    20 MHz channel's measured centre sits off its nominal centre by that error.
    We take the midpoint of the channel's −18 dB edges (robust to asymmetric
    traffic on a filled channel) and median across the channels present.
    Returns {offset_khz, channels, n} or None if nothing usable is in view.
    """
    n = len(power)
    if n < 16 or not (hi_mhz > lo_mhz):
        return None
    span = hi_mhz - lo_mhz
    freq = lambda i: lo_mhz + (i + 0.5) * span / n
    floor = sorted(power)[n // 5]                        # global 20th-pct noise floor
    found = []
    for ch, fc in _WIFI_CH.items():
        if fc < lo_mhz + 12 or fc > hi_mhz - 12:        # whole +-11 MHz window must fit (skip edge channels)
            continue
        win = [i for i in range(n) if abs(freq(i) - fc) <= 11.0]
        if len(win) < 8:
            continue
        peak = max(power[i] for i in win)
        if peak - floor < 12:                           # channel not clearly occupied
            continue
        # -10 dB edges of the strong central plateau. On an AVERAGED spectrum the
        # noise floor is low and stable, so a peak-relative threshold catches the
        # channel's ~20 MHz occupancy while rejecting lower adjacent-channel
        # bleed; its edges cross near +-10 MHz and the midpoint is the centre.
        thr = peak - 10.0
        wi = sorted(win)                                # ascending freq
        # Interpolate the exact edge crossings for sub-bin centre precision.
        left = right = None
        for k in range(1, len(wi)):
            if power[wi[k]] >= thr and power[wi[k - 1]] < thr:
                p0, p1 = power[wi[k - 1]], power[wi[k]]
                t = (thr - p0) / (p1 - p0) if p1 != p0 else 0.5
                left = freq(wi[k - 1]) + t * (freq(wi[k]) - freq(wi[k - 1]))
                break
        for k in range(len(wi) - 2, -1, -1):
            if power[wi[k]] >= thr and power[wi[k + 1]] < thr:
                p0, p1 = power[wi[k]], power[wi[k + 1]]
                t = (thr - p0) / (p1 - p0) if p1 != p0 else 0.5
                right = freq(wi[k]) + t * (freq(wi[k + 1]) - freq(wi[k]))
                break
        if left is None or right is None:
            continue
        width = right - left
        if not (15.0 <= width <= 24.0):                 # not a clean ~20 MHz channel (contaminated/partial)
            continue
        off = ((left + right) / 2.0 - fc) * 1000.0      # kHz
        if abs(off) <= 250:                             # sanity: crystal error is < ~100 kHz
            found.append((ch, off, round(width, 1)))
    if not found:
        return None
    vals = sorted(o[1] for o in found)
    spread = vals[-1] - vals[0]
    median = vals[len(vals) // 2]
    # Trust the measurement ONLY when at least two channels agree closely and the
    # result is within the physical crystal limit (~+-100 kHz at 2.44 GHz / ~40
    # ppm). A single channel can be skewed by an overlapping neighbour, so never
    # apply a correction off one — congested 2.4 GHz is easily contaminated.
    confident = (len(found) >= 2 and spread <= 40.0 and abs(median) <= 100.0)
    return {"offset_khz": median, "channels": [o[0] for o in found],
            "widths_mhz": [o[2] for o in found], "spread_khz": round(spread, 1),
            "n": len(found), "confident": confident}


def _tone_offset(power, lo_mhz, hi_mhz, rf_hz, search_khz=400.0, min_snr=10.0):
    """Frequency offset (kHz) of a HackRF CW pilot tone known to be at ``rf_hz``.

    Looks only within +-``search_khz`` of ``rf_hz`` for the strongest bin — a
    narrow window the ESP's crystal error can never exceed, which excludes the
    chip's fixed internal spurs elsewhere in the band. Interpolates the sub-bin
    peak. Returns {offset_khz, snr_db, measured_hz, bin} or None when no tone
    stands clearly above the floor. ``offset = measured - true`` (same sign
    convention as _wifi_offset). Pure.
    """
    n = len(power) if power else 0
    if n < 16 or not (hi_mhz > lo_mhz):
        return None
    span = hi_mhz - lo_mhz
    freq = lambda i: lo_mhz + (i + 0.5) * span / n          # MHz
    rf_mhz = rf_hz / 1e6
    win = [i for i in range(n) if abs(freq(i) - rf_mhz) <= search_khz / 1000.0]
    if len(win) < 5:
        return None
    floor = sorted(power)[n // 5]                           # global 20th-pct noise floor
    pk = max(win, key=lambda i: power[i])
    snr = power[pk] - floor
    if snr < min_snr:
        return None
    if 0 < pk < n - 1:                                      # parabolic sub-bin peak
        y0, y1, y2 = power[pk - 1], power[pk], power[pk + 1]
        denom = y0 - 2 * y1 + y2
        d = max(-1.0, min(1.0, 0.5 * (y0 - y2) / denom)) if denom else 0.0
    else:
        d = 0.0
    meas_mhz = lo_mhz + (pk + 0.5 + d) * span / n
    return {"offset_khz": (meas_mhz - rf_mhz) * 1000.0, "snr_db": round(snr, 1),
            "measured_hz": meas_mhz * 1e6, "bin": pk}


# --------------------------------------------------------------------------
# Low-level serial helpers
# --------------------------------------------------------------------------
def _esp_ports():
    """Return candidate serial devices, Espressif-VID first, env override at the front."""
    ports = []
    env = os.environ.get("RAGNAR_ESP_SDR_PORT")
    if env:
        ports.append(env)
    if list_ports is not None:
        for p in list_ports.comports():
            if p.device in ports:
                continue
            if (p.vid == _ESP_VID) or (p.device and "ttyACM" in p.device):
                ports.append(p.device)
    # Never probe a port another Ragnar component holds (a wardrive Huginn, the
    # serial console, the GPS ...): opening it would split its byte stream.
    try:
        import serial_claims
        held = serial_claims.claimed(exclude_owner="esp-sdr")
        if held:
            ports = [d for d in ports if os.path.realpath(d) not in held]
    except Exception:
        pass
    return ports


def _open(dev, timeout=_CMD_TIMEOUT):
    """Open a port without touching DTR/RTS (toggling them resets the ESP32)."""
    port = serial.Serial(port=None, baudrate=_BAUD, timeout=timeout,
                         write_timeout=_WRITE_TIMEOUT)
    port.dtr = False
    port.rts = False
    port.port = dev
    try:
        port.exclusive = True           # keep other clients off while we own it
    except Exception:
        pass
    port.open()
    return port


def _sync_lease(port, timeout=_LEASE_TIMEOUT):
    """Claim the firmware's single-client lease; True once it answers OK.

    Each ``RELEASE`` also serves as a SPEC stop byte, so a few writes both end
    any stream a crashed client left running and release the lease. A short
    timeout keeps discovery from stalling on a non-SDR Espressif port (e.g. a
    GPS node) that never answers OK.
    """
    old = port.timeout
    port.timeout = 0.2
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            try:
                # The leading newlines double as SPEC stop bytes, so this also
                # ends a stream a crashed/killed client left running. flush()
                # makes sure the stop byte goes out ahead of a big backlog. A
                # half-closed CDC endpoint can raise on read ("readiness but no
                # data"); keep nudging it until it drains and answers OK.
                port.write(b"\n\nRELEASE\n")
                try:
                    port.flush()
                except Exception:
                    pass
                line = port.readline()
                if line.strip() == b"OK":
                    return True
                for mark, label in _FOREIGN_MARKERS:
                    if mark in line:
                        raise _ForeignFirmware(label)
            except serial.SerialException:
                time.sleep(0.15)
        return False
    finally:
        port.timeout = old
        try:
            port.reset_input_buffer()
        except Exception:
            pass


def _drain_quiet(port, quiet=0.12, max_time=1.2):
    """Read and discard until the link goes quiet, settling a just-stopped stream.

    After a wedged SPEC stream is stopped, residual frame/debug bytes keep
    arriving for a moment and corrupt the next INFO read; drain them first.
    """
    old = port.timeout
    port.timeout = quiet
    end = time.monotonic() + max_time
    try:
        while time.monotonic() < end:
            try:
                if not port.read(4096):
                    return
            except serial.SerialException:
                time.sleep(0.05)
    finally:
        port.timeout = old


def _cmd(port, text):
    """Send one newline-terminated command and return the stripped text reply."""
    try:
        port.reset_input_buffer()
    except Exception:
        pass
    port.write((text + "\n").encode("ascii"))
    return port.readline().decode("ascii", "replace").strip()


def _is_esp_sdr(info, caps):
    """An ESP-SDR node answers INFO with an 'SDR' identity and advertises SPEC."""
    return ("SDR" in (info or "")) and ("SPEC" in (caps or "").split())


def _probe_once(dev):
    """One probe attempt on a fresh port. Returns an identity dict or None."""
    port = None
    try:
        port = _open(dev, timeout=_CMD_TIMEOUT)
        if not _sync_lease(port, timeout=3.0):
            return None
        _drain_quiet(port)                      # settle a just-stopped stream
        info = _cmd(port, "INFO")
        caps = _cmd(port, "CAPS")
        if not _is_esp_sdr(info, caps):
            # Residual bytes from a wedged stream can spoil the first INFO; a
            # fresh lease sync + drain settles it, still on this same open port.
            if not _sync_lease(port, timeout=3.0):
                return None
            _drain_quiet(port)
            info = _cmd(port, "INFO")
            caps = _cmd(port, "CAPS")
            if not _is_esp_sdr(info, caps):
                return None
        rng = _cmd(port, "RANGE?")
        lim = _cmd(port, "LIMITS?")
        spec = _cmd(port, "SPECINFO?")
        _cmd(port, "RELEASE")
        out = {"port": dev, "info": info, "caps": caps.split()}
        parts = info.split()
        out["chip"] = parts[0] if parts else "ESP-SDR"
        try:
            lo, hi = rng.split()[1:3]
            out["range_mhz"] = [int(lo), int(hi)]
        except Exception:
            out["range_mhz"] = [100, 6000]
        try:
            out["limits"] = json.loads(lim.split(" ", 1)[1])
        except Exception:
            out["limits"] = None
        try:
            out["profiles"] = json.loads(spec.split(" ", 1)[1]).get("profiles", [])
        except Exception:
            out["profiles"] = []
        return out
    except _ForeignFirmware as exc:
        _remember_not_sdr(dev, _NOT_SDR_TTL, str(exc))
        return None
    except Exception:
        return None
    finally:
        if port is not None:
            try:
                port.close()
            except Exception:
                pass


def _probe(dev, attempts=2):
    """Probe a device for ESP-SDR firmware, reopening between tries.

    The first open right after another process released the port can land on a
    not-yet-ready link whose lease sync fails; a fresh reopen a moment later
    succeeds, so detection doesn't flicker 'not connected' for one poll.
    """
    for i in range(attempts):
        ident = _probe_once(dev)
        if ident:
            return ident
        if dev in _not_sdr:                 # another firmware answered: no retry
            return None
        if i + 1 < attempts:
            time.sleep(0.25)
    key = _node_key(dev)
    if key and time.time() - key[2] >= _SETTLE_S:   # settled and still silent
        _remember_not_sdr(dev, _NO_ANSWER_TTL, "no ESP-SDR answer")
    return None


# --------------------------------------------------------------------------
# Frame decoding
# --------------------------------------------------------------------------
def decode_spc1(frame, bins):
    """Decode one ``SPC1`` frame body into a display-ordered dBFS list.

    ``frame`` is the full ``SPC1`` + payload + CRC32 (``bins + 32`` bytes).
    Returns ``(dbfs_list, ok, ffts)`` — ``ok`` is the CRC verdict.
    """
    if len(frame) != bins + 32 or frame[:4] != b"SPC1":
        return None, False, 0
    crc_ok = zlib.crc32(frame[:-4]) == struct.unpack("<I", frame[-4:])[0]
    ffts = struct.unpack("<H", frame[20:22])[0]
    mult = frame[27] or 2               # dB-code multiplier (always 2 in practice)
    codes = frame[28:28 + bins]
    half = bins // 2
    inv = 1.0 / mult
    out = [_FLOOR_DBFS] * bins
    for j in range(bins):
        fb = (half - j + bins) % bins   # fftshift + I/Q axis flip (ESP-WebSDR order)
        v = codes[fb] * inv - _DBFS_OFFSET
        out[j] = v if v > _FLOOR_DBFS else float(_FLOOR_DBFS)
    return out, crc_ok, ffts


# --------------------------------------------------------------------------
# Capture
# --------------------------------------------------------------------------
class EspCapture:
    """Own the ESP-SDR serial link, a ``SPEC`` stream, and a ring of frames."""

    def __init__(self):
        self._lock = threading.Lock()
        self._thread = None
        self._stop = threading.Event()
        self._frames = []               # list of {seq, ts, power:[int]}
        self._seq = 0
        self._maxhold = None
        self._error = None
        self._sig = None                # restart only on a real config change
        self._band = None
        self._center_mhz = None
        self._fs = None
        self._bins = _FFT_BINS
        self._rate_code = 0
        self._lo_mhz = None
        self._hi_mhz = None
        self._rbw_hz = None
        self._identity = None           # last good _probe() result
        self._port_dev = None
        self._running = False
        self._fofs = _load_fofs()       # frequency trim (kHz) sent on every start
        self._fofs_ok = False           # does the connected chip support FOFS?
        self._last_start = (_DEFAULT_BAND, None, None, None, None)  # for re-applying FOFS
        self._trim = None               # last auto-trim result
        self._gain = None               # None = hardware AGC; int = manual gain index
        self._gain_limits = [0, 82, 1]  # [min, max, step] gain indices (from LIMITS?)

    # -- config resolution -------------------------------------------------
    def _resolve(self, band, lo_mhz, hi_mhz, ident=None):
        """Map a band/zoom request to (label, centre MHz, rate_code).

        A zoom picks the slowest sample rate the node offers that still spans
        the request (finer bins). The firmware tunes whole MHz from 100 to
        6000, so a window reaching past 6 GHz keeps its centre at 6000."""
        try:
            if lo_mhz is not None and hi_mhz is not None:
                lo_mhz, hi_mhz = float(lo_mhz), float(hi_mhz)
                if hi_mhz - lo_mhz >= 0.1 and 60 <= lo_mhz and hi_mhz <= 6040:
                    rate = _pick_rate(hi_mhz - lo_mhz, ident)
                    center = min(6000, max(100, round((lo_mhz + hi_mhz) / 2)))
                    return "zoom", center, rate
        except (TypeError, ValueError):
            pass
        band = band if band in BANDS else _DEFAULT_BAND
        center, rate = BANDS[band]
        return band, center, rate

    # -- lifecycle ---------------------------------------------------------
    def start(self, band=_DEFAULT_BAND, lo_mhz=None, hi_mhz=None, fft_bins=None, gain="__keep__"):
        if serial is None:
            return {"ok": False, "error": "pyserial not installed (%s)" % _SERIAL_ERR}
        # On a retune (zoom/band change) we were just streaming from this node,
        # so reuse the known identity and skip a full re-probe — that keeps the
        # restart fast. Only discover from scratch when we don't know the device.
        ident = self._identity or _probe_first()
        if not ident:
            return {"ok": False, "error": "no ESP-SDR node detected"}
        if gain != "__keep__":                          # None = hardware AGC; int = manual index
            self._gain = _parse_gain(gain, self._gain_limits)
        try:
            lims = (ident.get("limits") or {}).get("gain")
            if lims and len(lims) >= 3:
                self._gain_limits = [int(lims[0]), int(lims[1]), int(lims[2])]
        except Exception:
            pass
        if (lo_mhz is None or hi_mhz is None) and band in C5_BANDS and not _is_c5(ident):
            return {"ok": False, "error": "The %s GHz band needs an ESP32-C5; this node is %s, "
                    "which receives 2.4 GHz only" % (band, ident.get("chip", "ESP-SDR"))}
        label, center, rate = self._resolve(band, lo_mhz, hi_mhz, ident)
        try:
            bins = int(fft_bins) if fft_bins else _FFT_BINS
        except (TypeError, ValueError):
            bins = _FFT_BINS
        if bins not in (256, 512, 1024, 2048):
            bins = _FFT_BINS
        # FOFS is part of the signature, so applying a new trim forces a restart.
        sig = (ident["port"], label, center, rate, bins, self._fofs, self._gain)
        with self._lock:
            self._last_start = (band, lo_mhz, hi_mhz, fft_bins, self._gain)
            self._fofs_ok = _fofs_supported(ident)
            if self._thread and self._thread.is_alive():
                if sig == self._sig:
                    return {"ok": True, "already": True, "band": label}
                self._stop_locked()
            self._identity = ident
            self._port_dev = ident["port"]
            self._stop.clear()
            self._frames = []
            self._seq = 0
            self._band = label
            self._center_mhz = center
            self._rate_code = rate
            self._bins = bins
            self._fs = _RATES.get(rate, 80_000_000)
            self._lo_mhz = center - self._fs / 2 / 1e6
            self._hi_mhz = center + self._fs / 2 / 1e6
            self._rbw_hz = self._fs / bins
            self._maxhold = [_FLOOR_DBFS] * bins
            self._error = None
            self._sig = sig
            self._running = True
            self._thread = threading.Thread(target=self._run_loop, daemon=True,
                                            name="esp-sdr-spec")
            self._thread.start()
        return {"ok": True, "band": label, "center_mhz": center,
                "range_mhz": [self._lo_mhz, self._hi_mhz], "rate_hz": self._fs}

    def stop(self):
        with self._lock:
            self._stop_locked()
        return {"ok": True}

    def _stop_locked(self):
        self._stop.set()
        t = self._thread
        if t and t.is_alive() and t is not threading.current_thread():
            self._lock.release()
            try:
                t.join(timeout=4)
            finally:
                self._lock.acquire()
        self._thread = None
        self._running = False
        self._band = None

    # -- capture thread ----------------------------------------------------
    def _profile_for(self, port, rate, bins):
        """Pick (stride, units_per_frame) for this (rate, bins) from SPECINFO."""
        try:
            line = _cmd(port, "SPECINFO?")
            profiles = json.loads(line.split(" ", 1)[1]).get("profiles", [])
            for p in profiles:
                if len(p) >= 5 and int(p[1]) == rate and int(p[2]) == bins:
                    return int(p[3]), int(p[4])
        except Exception:
            pass
        return _STRIDE_UNITS.get((rate, bins), (bins // 256, bins // 256))

    def _read_exact(self, port, n):
        """Read exactly n bytes, yielding to the stop flag between reads."""
        buf = bytearray()
        while len(buf) < n:
            if self._stop.is_set():
                return None
            chunk = port.read(n - len(buf))
            if chunk:
                buf.extend(chunk)
        return bytes(buf)

    def _run_loop(self):
        port = None
        try:
            port = _open(self._port_dev, timeout=0.2)
            if not _sync_lease(port):
                self._error = "ESP-SDR did not grant the serial lease"
                return
            _drain_quiet(port)                   # settle any residual stream
            if self._fofs_ok:                    # apply the frequency trim (ignored if unsupported)
                _cmd(port, "FOFS %d" % self._fofs)
            _cmd(port, "FREQ %d" % self._center_mhz)
            _cmd(port, "BANDWIDTH 0")            # widest analog filter
            if self._gain is None:
                _cmd(port, "GAIN HARDWARE")      # hardware AGC (default)
            else:
                _cmd(port, "GAIN MANUAL %d" % self._gain)
            stride, units = self._profile_for(port, self._rate_code, self._bins)
            try:
                port.reset_input_buffer()
            except Exception:
                pass
            port.write(("SPEC 0 %d %d %d %d %d\n" % (
                stride, units, _DETECTOR, self._rate_code, self._bins)).encode("ascii"))
            hdr = port.readline().decode("ascii", "replace").strip().split()
            if len(hdr) < 2 or hdr[0] != "SPEC":
                self._error = "ESP-SDR refused SPEC: %s" % (" ".join(hdr) or "no reply")
                return
            try:                                 # trust the firmware's reported centre/fs
                self._fs = int(hdr[2])
                center = float(hdr[4]) if len(hdr) > 4 else self._center_mhz
                self._lo_mhz = center - self._fs / 2 / 1e6
                self._hi_mhz = center + self._fs / 2 / 1e6
                self._rbw_hz = self._fs / self._bins
            except (ValueError, IndexError):
                pass
            self._stream(port)
        except Exception as exc:                 # pragma: no cover - defensive
            self._error = str(exc)
        finally:
            if port is not None:
                try:
                    # Clean stop: a short lease sync writes the stop byte and
                    # waits for OK, so the SPEC stream is *confirmed* stopped (an
                    # unverified stop occasionally left it streaming -> wedged).
                    # 1 s is plenty for an idle/ending stream (~0.6 s typical) and
                    # keeps the thread exiting well inside stop()'s join window, so
                    # the exclusive port lock frees promptly for a fast retune.
                    # Anything left over is settled by the next start's own sync.
                    _sync_lease(port, timeout=1.0)
                    _drain_quiet(port, max_time=0.3)
                except Exception:
                    pass
                try:
                    port.close()
                except Exception:
                    pass
            self._running = False

    def _stream(self, port):
        bins = self._bins
        accum = None
        last_push = time.time()
        while not self._stop.is_set():
            magic = self._read_exact(port, 4)
            if magic is None:
                break
            if magic == b"SPC1":
                body = self._read_exact(port, bins + 28)
                if body is None:
                    break
                dbfs, ok, ffts = decode_spc1(magic + body, bins)
                if not ok or not dbfs:
                    continue
                accum = dbfs if accum is None else [a if a > b else b
                                                    for a, b in zip(accum, dbfs)]
            elif magic == b"SPS1":
                if self._read_exact(port, 36) is None:  # stats frame; discard
                    break
                continue
            elif magic == b"SPEC":
                self._error = None                 # SPECEND: stream ended host-side
                break
            else:
                continue                           # resync on the next magic
            now = time.time()
            if accum is not None and now - last_push >= _DISPLAY_INTERVAL:
                self._push_frame(accum)
                accum = None
                last_push = now

    def _push_frame(self, grid):
        ints = [int(round(v)) for v in grid]
        with self._lock:
            self._seq += 1
            self._frames.append({"seq": self._seq, "ts": time.time(), "power": ints})
            if len(self._frames) > _RING_FRAMES:
                self._frames = self._frames[-_RING_FRAMES:]
            if self._maxhold is None:
                self._maxhold = list(ints)
            else:
                self._maxhold = [max(a, b) for a, b in zip(self._maxhold, ints)]

    # -- readers -----------------------------------------------------------
    def _fofs_ppm(self, fofs=None):
        """ppm equivalent of a FOFS (kHz) at the current centre (or 2442 MHz)."""
        fofs = self._fofs if fofs is None else fofs
        center = self._center_mhz or 2442
        return round(fofs * 1000.0 / (center * 1e6) * 1e6, 2)

    def trim_state(self):
        with self._lock:
            return {"fofs_khz": self._fofs, "fofs_ppm": self._fofs_ppm(),
                    "supported": self._fofs_ok, "last": self._trim}

    def status(self):
        with self._lock:
            running = bool(self._thread and self._thread.is_alive())
            return {"running": running, "band": self._band,
                    "frames_buffered": len(self._frames), "seq": self._seq,
                    "bins": self._bins, "center_mhz": self._center_mhz,
                    "rate_hz": self._fs, "rbw_hz": self._rbw_hz,
                    "band_mhz": [self._lo_mhz, self._hi_mhz] if self._lo_mhz else None,
                    "floor_dbm": _FLOOR_DBFS, "error": self._error,
                    "fofs_khz": self._fofs, "fofs_ppm": self._fofs_ppm(),
                    "fofs_supported": self._fofs_ok, "trim": self._trim,
                    "gain": self._gain, "gain_hardware": self._gain is None,
                    "gain_limits": self._gain_limits, "fft_bins": self._bins}

    def get_frames(self, since=0):
        try:
            since = int(since)
        except (TypeError, ValueError):
            since = 0
        with self._lock:
            new = [f for f in self._frames if f["seq"] > since]
            return {"frames": new, "seq": self._seq, "band": self._band,
                    "band_mhz": [self._lo_mhz, self._hi_mhz] if self._lo_mhz else None,
                    "bins": self._bins, "floor_dbm": _FLOOR_DBFS,
                    "rbw_hz": self._rbw_hz, "detector": "peak",
                    "max_hold": list(self._maxhold) if self._maxhold else None,
                    "running": bool(self._thread and self._thread.is_alive()),
                    "error": self._error, "fofs_khz": self._fofs}

    # -- frequency trim (FOFS) --------------------------------------------
    def set_fofs(self, khz):
        """Set the LO frequency trim (kHz) and re-apply it to a live capture."""
        try:
            khz = int(round(float(khz)))
        except (TypeError, ValueError):
            return {"ok": False, "error": "invalid FOFS value"}
        khz = max(-_FOFS_LIMIT, min(_FOFS_LIMIT, khz))
        with self._lock:
            self._fofs = khz
            running = bool(self._thread and self._thread.is_alive())
            args = self._last_start
        _save_fofs(khz)
        if running:
            # FOFS is in the start signature, so this restarts with the new trim.
            self.start(args[0], lo_mhz=args[1], hi_mhz=args[2], fft_bins=args[3])
        return {"ok": True, "fofs_khz": khz, "fofs_ppm": self._fofs_ppm(khz)}

    def auto_trim(self, settle=6.0):
        """Null the crystal drift against the 2.4 GHz Wi-Fi channel centres.

        Reconfigures to a high-resolution full-band 2.4 GHz sweep, averages a few
        seconds of spectra (a clean, stable noise floor — better than max-hold
        for locating channel centres), measures the Wi-Fi channel-centre offset,
        and applies the FOFS correction ONLY when the measurement is confident
        (the channels agree and show a clean ~20 MHz shape). Then restores the
        previous view. Blocks for ~`settle` seconds — it's a calibration action.
        """
        with self._lock:
            supported = self._fofs_ok
            saved = self._last_start
            fofs = self._fofs
            have_device = bool(self._identity) or bool(self._thread and self._thread.is_alive())
        if serial is None or not have_device:
            return {"ok": False, "error": "no ESP-SDR node detected"}
        if not supported:
            return {"ok": False, "error": "this ESP chip has no FOFS trim (S3/S31 only)"}
        # High-res full-2.4-GHz measurement sweep (2048 bins = ~39 kHz/bin).
        r = self.start(band="2.4", fft_bins=2048)
        if not r.get("ok"):
            return {"ok": False, "error": r.get("error", "could not start measurement sweep")}
        time.sleep(max(2.0, settle))                    # accumulate so bursty channels fill
        with self._lock:
            lo, hi = self._lo_mhz, self._hi_mhz
            mh = list(self._maxhold) if self._maxhold else None
        # Max-hold fills a bursty channel's full 20 MHz; the peak-relative edge in
        # _wifi_offset catches only each channel's strong plateau (so lower
        # adjacent-channel bleed is excluded), and the width + agreement guards
        # reject anything contaminated. See _wifi_offset.
        meas = _wifi_offset(mh, lo, hi) if (mh and lo is not None) else None
        result = None
        if meas and meas.get("confident"):
            new_fofs = max(-_FOFS_LIMIT, min(_FOFS_LIMIT, int(round(fofs - meas["offset_khz"]))))
            with self._lock:
                self._fofs = new_fofs
            _save_fofs(new_fofs)
            result = {"ok": True, "offset_khz": round(meas["offset_khz"], 1),
                      "channels": meas["channels"], "widths_mhz": meas["widths_mhz"],
                      "spread_khz": meas["spread_khz"], "old_fofs": fofs, "fofs_khz": new_fofs,
                      "fofs_ppm": self._fofs_ppm(new_fofs), "ts": time.time()}
            with self._lock:
                self._trim = result
        # Restore the previous view (carries the new FOFS via the start signature).
        self.start(saved[0], lo_mhz=saved[1], hi_mhz=saved[2], fft_bins=saved[3])
        if result:
            return result
        if meas:                                        # measured, but not confident enough to apply
            chans = "/".join(str(c) for c in meas["channels"])
            if meas["n"] < 2:
                why = "only ch %s had a clean lock — need two agreeing channels (ch 6 and 11)" % chans
            elif abs(meas["offset_khz"]) > 100:
                why = "offset %+d kHz exceeds the crystal's physical range (likely a mis-read)" % int(meas["offset_khz"])
            else:
                why = "ch %s disagreed by %d kHz" % (chans, int(meas["spread_khz"]))
            return {"ok": False, "offset_khz": round(meas["offset_khz"], 1),
                    "spread_khz": meas["spread_khz"], "channels": meas["channels"],
                    "error": "no confident Wi-Fi lock — %s. 2.4 GHz is too congested here; "
                             "use manual trim or the HackRF reference." % why}
        return {"ok": False, "error": "no clean 2.4 GHz Wi-Fi channel to lock onto — "
                "needs ch 1/6/11 traffic; try again near an access point"}

    def calibrate_vs_tone(self, rf_hz, tx_on=None, tx_off=None, settle=3.0, search_khz=400.0):
        """Trim the crystal against a HackRF CW pilot tone known to be at ``rf_hz``.

        Tunes the ESP to a narrow window around ``rf_hz`` and, when ``tx_on`` /
        ``tx_off`` callbacks are given (the web route's HackRF TX control),
        **difference-measures** it: a max-hold with the tone OFF (``tx_on`` not
        yet called) and one with it ON, then locks onto the bin the tone *adds*.
        Differencing cancels ambient Wi-Fi and the ESP's own fixed spurs, so the
        pilot is found even when it sits on a busy channel (2437 MHz = Wi-Fi ch6)
        — the single-pass version could otherwise grab an ambient peak and apply
        a wrong trim. Without the callbacks it falls back to a single max-hold
        (assumes the tone is already transmitting). Restores the previous view.
        """
        with self._lock:
            supported = self._fofs_ok
            saved = self._last_start
            fofs = self._fofs
            have_device = bool(self._identity) or bool(self._thread and self._thread.is_alive())
        if serial is None or not have_device:
            return {"ok": False, "error": "no ESP-SDR node detected"}
        if not supported:
            return {"ok": False, "error": "this ESP chip has no FOFS trim (S3/S31 only)"}
        center = rf_hz / 1e6
        half = 5.0                                       # +-5 MHz window, 2048 bins (~5 kHz/bin)
        r = self.start(band=None, lo_mhz=center - half, hi_mhz=center + half, fft_bins=2048)
        if not r.get("ok"):
            return {"ok": False, "error": r.get("error", "could not start measurement sweep")}

        def _grab(sec):                                  # AVERAGE the frames over the dwell
            # Average (not max-hold): the CW pilot is in every frame so it stays
            # up, while bursty Wi-Fi / BLE is present in only some frames and
            # averages down — so the tone-on minus tone-off difference isolates
            # the continuous pilot even on a busy channel.
            with self._lock:
                start_seq = self._seq
            time.sleep(max(1.5, sec))
            with self._lock:
                rows = [f["power"] for f in self._frames if f["seq"] > start_seq]
                glo, ghi = self._lo_mhz, self._hi_mhz
            if not rows:
                return None, glo, ghi
            width = len(rows[0])
            acc = [0.0] * width
            cnt = 0
            for r in rows:
                if len(r) == width:
                    for i in range(width):
                        acc[i] += r[i]
                    cnt += 1
            if not cnt:
                return None, glo, ghi
            return ([v / cnt for v in acc], glo, ghi)

        baseline = tone = None
        lo = hi = None
        txr = {"ok": True}
        try:
            if tx_on is not None:
                baseline, lo, hi = _grab(settle)         # ambient, tone OFF
                txr = tx_on() or {"ok": True}
                if txr.get("ok", True):
                    tone, lo, hi = _grab(settle)         # ambient + tone, tone ON
            else:
                tone, lo, hi = _grab(settle)             # legacy single pass (tone already on)
        finally:
            if tx_off is not None:
                try:
                    tx_off()
                except Exception:                        # pragma: no cover - defensive
                    pass
        self.start(saved[0], lo_mhz=saved[1], hi_mhz=saved[2], fft_bins=saved[3])  # restore view

        if not txr.get("ok", True):
            return {"ok": False, "error": txr.get("error", "HackRF transmit failed")}
        if not (tone and lo is not None):
            return {"ok": False, "error": "no spectrum from the ESP during calibration"}
        if baseline is not None and len(baseline) == len(tone):
            spec = [tone[i] - baseline[i] for i in range(len(tone))]   # tone rise over ambient
            min_snr, kind = 6.0, "rose"
        else:
            spec = tone                                  # single-pass fallback
            min_snr, kind = 10.0, "peaked"
        meas = _tone_offset(spec, lo, hi, rf_hz, search_khz=search_khz, min_snr=min_snr)
        if meas is None:
            return {"ok": False, "error": "couldn't see the HackRF pilot %s above the ambient on "
                    "%.3f MHz — move the HackRF next to the ESP or raise the TX gain" % (kind, rf_hz / 1e6)}
        if abs(meas["offset_khz"]) > search_khz:
            return {"ok": False, "offset_khz": round(meas["offset_khz"], 1),
                    "error": "the tone read %+d kHz off — beyond the search window; is the HackRF on "
                             "%.3f MHz?" % (int(meas["offset_khz"]), rf_hz / 1e6)}
        # On this firmware +FOFS raises the LO, so a fixed carrier reads LOWER:
        # measured_offset = crystal_error - fofs. The trim that nulls it is
        # fofs + offset (converges in one step; the opposite sign diverges).
        new_fofs = max(-_FOFS_LIMIT, min(_FOFS_LIMIT, int(round(fofs + meas["offset_khz"]))))
        with self._lock:
            self._fofs = new_fofs
        _save_fofs(new_fofs)
        result = {"ok": True, "offset_khz": round(meas["offset_khz"], 1), "rise_db": meas["snr_db"],
                  "snr_db": meas["snr_db"], "measured_hz": round(meas["measured_hz"], 0),
                  "rf_hz": int(rf_hz), "baseline": baseline is not None,
                  "old_fofs": fofs, "fofs_khz": new_fofs, "fofs_ppm": self._fofs_ppm(new_fofs),
                  "ref": "HackRF tone", "ts": time.time()}
        with self._lock:
            self._trim = result
        return result

    def calibrate_vs_reference(self, ref_power, ref_lo, ref_hi, label="HackRF", settle=5.0):
        """Calibrate FOFS against a TCXO reference spectrum of the same band.

        `ref_power` is a reference radio's max-hold over [ref_lo, ref_hi] MHz (a
        HackRF — accurate TCXO). We capture the ESP's own max-hold over the 2.4
        band and cross-correlate the two band shapes: both radios see the same
        ambient RF, so the lag that aligns them is the ESP's frequency error,
        and overlapping-channel contamination cancels (it's in both). Robust and
        signal-agnostic — far better than the ambient-Wi-Fi lock. Blocks ~`settle`
        seconds while the ESP max-hold fills; restores the previous view after.
        """
        with self._lock:
            supported = self._fofs_ok
            saved = self._last_start
            fofs = self._fofs
            have_device = bool(self._identity) or bool(self._thread and self._thread.is_alive())
        if serial is None or not have_device:
            return {"ok": False, "error": "no ESP-SDR node detected"}
        if not supported:
            return {"ok": False, "error": "this ESP chip has no FOFS trim (S3/S31 only)"}
        if not ref_power or ref_lo is None or ref_hi is None or (ref_hi - ref_lo) < 20:
            return {"ok": False, "error": "HackRF reference capture too small"}
        # Measure the ESP over the SAME window as the reference (a narrow ~40 MHz
        # window gives both radios fine-enough resolution for an accurate lag; the
        # full 80 MHz band's coarse HackRF bins bias the correlation low).
        center = (ref_lo + ref_hi) / 2.0
        half = min(40.0, (ref_hi - ref_lo) / 2.0)
        r = self.start(band=None, lo_mhz=center - half, hi_mhz=center + half, fft_bins=2048)
        if not r.get("ok"):
            return {"ok": False, "error": r.get("error", "could not start measurement sweep")}
        time.sleep(max(2.0, settle))
        with self._lock:
            mh = list(self._maxhold) if self._maxhold else None
            lo, hi = self._lo_mhz, self._hi_mhz
        xc = _xcorr_offset(mh, lo, hi, ref_power, ref_lo, ref_hi) if (mh and lo is not None) else None
        result = None
        if xc and xc["corr"] >= 0.5 and abs(xc["offset_khz"]) <= 150:
            new_fofs = max(-_FOFS_LIMIT, min(_FOFS_LIMIT, int(round(fofs - xc["offset_khz"]))))
            with self._lock:
                self._fofs = new_fofs
            _save_fofs(new_fofs)
            result = {"ok": True, "offset_khz": round(xc["offset_khz"], 1), "corr": xc["corr"],
                      "overlap_mhz": xc["overlap_mhz"], "old_fofs": fofs, "fofs_khz": new_fofs,
                      "fofs_ppm": self._fofs_ppm(new_fofs), "ref": label, "ts": time.time()}
            with self._lock:
                self._trim = result
        self.start(saved[0], lo_mhz=saved[1], hi_mhz=saved[2], fft_bins=saved[3])
        if result:
            return result
        if xc and xc["corr"] < 0.5:
            return {"ok": False, "corr": xc["corr"],
                    "error": "weak correlation with the HackRF (%.2f) — not enough common signal; "
                             "aim both at an active band and retry" % xc["corr"]}
        if xc:
            return {"ok": False, "offset_khz": round(xc["offset_khz"], 1),
                    "error": "measured offset %+d kHz exceeds the crystal's range — check both radios "
                             "are on 2.4 GHz" % int(xc["offset_khz"])}
        return {"ok": False, "error": "could not correlate the ESP against the HackRF reference"}


# --------------------------------------------------------------------------
# Module-level singleton + detection cache the web routes drive
# --------------------------------------------------------------------------
_capture = EspCapture()
_detect_cache = {"ident": None, "ts": 0.0}
_DETECT_TTL = 8.0                       # re-scan at most this often while idle


def _probe_first():
    """Find the ESP-SDR node, preferring the last-known-good port. Cached."""
    now = time.time()
    cached = _detect_cache["ident"]
    if cached and (now - _detect_cache["ts"]) < _DETECT_TTL:
        return cached
    order = []
    present = _esp_ports()
    if cached:
        order.append(cached["port"])
    for dev in present:
        if dev not in order:
            order.append(dev)
    mono = time.monotonic()
    for dev in list(_not_sdr):              # unplugged/re-flashed, or expired: forget
        exp, _label, key = _not_sdr[dev]
        if dev not in present or exp <= mono or key != _node_key(dev):
            _not_sdr.pop(dev, None)
    order = [d for d in order if d not in _not_sdr]
    for dev in order:
        ident = _probe(dev)
        if ident:
            _detect_cache["ident"] = ident
            _detect_cache["ts"] = now
            return ident
    _detect_cache["ident"] = None
    _detect_cache["ts"] = now
    return None


def detect():
    """Report whether an ESP-SDR node is present, without disturbing a capture."""
    if serial is None:
        return {"available": False, "error": "pyserial not installed (%s)" % _SERIAL_ERR}
    if _capture._running and _capture._identity:
        ident = _capture._identity
        return {"available": True, "streaming": True, "port": ident["port"],
                "model_name": ident.get("chip", "ESP-SDR"),
                "board": ident.get("chip", "ESP-SDR"),
                "bands": bands_for(ident), "range_mhz": ident.get("range_mhz")}
    ident = _probe_first()
    if not ident:
        _capture._identity = None   # device gone: don't let start() reuse a dead port
        ports = _esp_ports()
        if not ports:
            err = "No Espressif serial device found on USB"
        else:
            err = "Espressif device present but not running ESP-SDR firmware"
        out = {"available": False, "error": err, "ports_seen": ports}
        other = {d: v[1] for d, v in _not_sdr.items() if d in ports}
        if other:
            out["other_firmware"] = other   # e.g. {"/dev/ttyACM1": "Huginn"}
        return out
    _capture._identity = ident      # keep the known device fresh for fast retunes
    return {"available": True, "port": ident["port"],
            "model_name": ident.get("chip", "ESP-SDR"),
            "board": ident.get("chip", "ESP-SDR"),
            "bands": bands_for(ident), "range_mhz": ident.get("range_mhz"),
            "info": ident.get("info")}


def start(band=_DEFAULT_BAND, lo_mhz=None, hi_mhz=None, fft_bins=None, gain="__keep__"):
    return _capture.start(band=band, lo_mhz=lo_mhz, hi_mhz=hi_mhz, fft_bins=fft_bins, gain=gain)


def stop():
    return _capture.stop()


def status():
    st = _capture.status()
    st["detect"] = detect()
    return st


def get_frames(since=0):
    return _capture.get_frames(since)


def set_fofs(khz):
    return _capture.set_fofs(khz)


def auto_trim(settle=6.0):
    return _capture.auto_trim(settle=settle)


def calibrate_vs_tone(rf_hz, tx_on=None, tx_off=None, settle=3.0, search_khz=400.0):
    return _capture.calibrate_vs_tone(rf_hz, tx_on=tx_on, tx_off=tx_off,
                                      settle=settle, search_khz=search_khz)


def calibrate_vs_reference(ref_power, ref_lo, ref_hi, label="HackRF", settle=5.0):
    return _capture.calibrate_vs_reference(ref_power, ref_lo, ref_hi, label=label, settle=settle)


def trim_state():
    return _capture.trim_state()


# --------------------------------------------------------------------------
# Self-test (pure decode / config checks — no hardware needed)
# --------------------------------------------------------------------------
def _make_spc1(codes, mult=2):
    """Build a well-formed SPC1 frame carrying the given power codes."""
    n = len(codes)
    log2n = n.bit_length() - 1
    head = bytearray(28)
    head[0:4] = b"SPC1"
    head[20:22] = struct.pack("<H", 4)          # completed FFTs
    head[26] = log2n
    head[27] = mult
    body = bytes(head) + bytes(codes)
    return body + struct.pack("<I", zlib.crc32(body))


def selftest():
    results = []

    def check(name, ok, detail=""):
        results.append({"name": name, "ok": bool(ok), "detail": detail})

    check("pyserial present", serial is not None, _SERIAL_ERR or "")

    # A single tone one bin right of DC must land just right of centre after the
    # fftshift + axis flip, and decode to its dBFS value.
    n = 512
    codes = [10] * n
    tone_fb = (1) % n                               # firmware bin 1 (DC + 1)
    codes[tone_fb] = 200
    dbfs, ok, ffts = decode_spc1(_make_spc1(codes), n)
    check("SPC1 CRC verifies", ok)
    check("decoded length matches bins", dbfs and len(dbfs) == n, str(len(dbfs or [])))
    # display column for firmware bin fb solves (n/2 - j) % n == fb  ->  j = n/2 - fb
    j_tone = (n // 2 - tone_fb) % n
    peak = max(range(n), key=lambda i: dbfs[i]) if dbfs else -1
    check("tone maps to expected column", peak == j_tone, "peak=%d expected=%d" % (peak, j_tone))
    check("dBFS conversion correct", dbfs and abs(dbfs[peak] - (200 / 2 - _DBFS_OFFSET)) < 1e-6,
          "%.2f" % (dbfs[peak] if dbfs else 0))
    # Code 0 is the quantization floor (-84.3 dBFS); nothing decodes below floor_dbm.
    codes0 = [0] * n
    dbfs0, _, _ = decode_spc1(_make_spc1(codes0), n)
    check("code 0 -> quantization floor", dbfs0 and abs(dbfs0[0] - (-_DBFS_OFFSET)) < 1e-6,
          "%.2f" % (dbfs0[0] if dbfs0 else 0))
    check("no value below floor_dbm", dbfs0 and min(dbfs0) >= float(_FLOOR_DBFS),
          "min=%.1f floor=%d" % (min(dbfs0) if dbfs0 else 0, _FLOOR_DBFS))

    # Corrupt CRC must be rejected.
    bad = bytearray(_make_spc1(codes))
    bad[-1] ^= 0xFF
    _, ok_bad, _ = decode_spc1(bytes(bad), n)
    check("corrupt CRC rejected", not ok_bad)

    # Config resolution: band + zoom.
    cap = EspCapture()
    lbl, c, r = cap._resolve("2.4", None, None)
    check("band 2.4 -> 2442/80MS", lbl == "2.4" and c == 2442 and r == 0, "%s %d %d" % (lbl, c, r))
    lbl, c, r = cap._resolve(None, 2437e6 / 1e6, 2437e6 / 1e6 + 10)  # 10 MHz zoom
    check("narrow zoom -> 16 MS/s", r == 6, "rate=%d" % r)
    lbl, c, r = cap._resolve(None, 2400, 2460)                      # 60 MHz zoom
    check("wide zoom -> 80 MS/s", r == 0, "rate=%d" % r)

    # ESP32-C5: 5/6 GHz presets, and its own sample-rate set (no 16 MS/s).
    c5 = {"chip": "C5SDR", "profiles": [[hz, code, 512, 1, 1, 0] for code, hz in
                                        ((0, 80_000_000), (1, 40_000_000), (2, 20_000_000),
                                         (3, 10_000_000), (4, 8_000_000), (5, 4_000_000))]}
    s3 = {"chip": "S3SDR", "profiles": [[80_000_000, 0, 512, 12, 10], [40_000_000, 1, 512, 5, 5],
                                        [16_000_000, 6, 512, 2, 2]]}
    check("S3 lists 2.4 GHz presets only", bands_for(s3) == ["2.3", "2.4", "2.45", "2.6"],
          str(bands_for(s3)))
    check("C5 lists 5 and 6 GHz presets too",
          bands_for(c5)[:4] == ["2.3", "2.4", "2.45", "2.6"] and bands_for(c5)[4:] == list(C5_BANDS),
          str(bands_for(c5)))
    # Each 80 MHz window starts at the lower edge of a 20 MHz Wi-Fi channel:
    # 5 GHz channel n is centred on 5000 + 5n MHz, 6 GHz channel n on 5950 + 5n.
    first = [(BANDS[b][0] - 30 - (5950 if b == "6.0" else 5000)) // 5 for b in C5_BANDS]
    check("C5 windows start on Wi-Fi channels 36/52/100/116/132/149/165 and 6 GHz ch 1",
          first == [36, 52, 100, 116, 132, 149, 165, 1], str(first))
    check("every C5 centre is tunable (<= 6000 MHz)", all(BANDS[b][0] <= 6000 for b in C5_BANDS))
    lbl, c, r = cap._resolve(None, 5175, 5185, c5)                  # 10 MHz zoom on a C5
    check("C5 narrow zoom -> 10 MS/s (C5 has no 16)", r == 3 and c == 5180, "rate=%d c=%d" % (r, c))
    lbl, c, r = cap._resolve(None, 5200, 5230, c5)                  # 30 MHz zoom
    check("C5 30 MHz zoom -> 40 MS/s", r == 1, "rate=%d" % r)
    lbl, c, r = cap._resolve(None, 2437, 2440, c5)                  # 3 MHz zoom
    check("C5 3 MHz zoom -> 4 MS/s", r == 5, "rate=%d" % r)
    lbl, c, r = cap._resolve(None, 2437, 2447, s3)
    check("S3 narrow zoom -> 16 MS/s", r == 6, "rate=%d" % r)
    lbl, c, r = cap._resolve(None, 5990, 6020, c5)                  # past the 6000 MHz tuning top
    check("zoom past 6 GHz keeps the centre at 6000", c == 6000 and r == 1, "c=%d r=%d" % (c, r))
    cap._identity = s3
    res = cap.start(band="5.5")
    check("a 5 GHz preset on an S3 is refused", not res.get("ok") and "C5" in res.get("error", ""),
          str(res))
    cap._identity = None

    # Wi-Fi offset estimator: build a 2.4 band with ch6/ch11 shifted -30 kHz.
    nb = 2048
    tr = [-80.0] * nb
    frq = lambda i: 2402.0 + (i + 0.5) * 80.0 / nb
    for ctr in (2437.0 - 0.030, 2462.0 - 0.030):
        for i in range(nb):
            if abs(frq(i) - ctr) <= 10.0:
                tr[i] = -20.0
    wo = _wifi_offset(tr, 2402.0, 2482.0)
    check("wifi offset detects shift", wo and abs(wo["offset_khz"] - (-30)) < 45,
          "%.0f kHz" % (wo["offset_khz"] if wo else 0))
    check("wifi offset confident when channels agree", wo and wo["confident"],
          "spread %.0f" % (wo["spread_khz"] if wo else -1))
    check("wifi offset None on empty band", _wifi_offset([-80.0] * nb, 2402.0, 2482.0) is None)
    # disagreement -> not confident (won't apply)
    tr2 = [-80.0] * nb
    for ctr in (2437.0 - 0.030, 2462.0 + 0.090):
        for i in range(nb):
            if abs(frq(i) - ctr) <= 10.0:
                tr2[i] = -20.0
    wo2 = _wifi_offset(tr2, 2402.0, 2482.0)
    check("wifi offset not confident when channels disagree", wo2 and not wo2["confident"],
          "spread %.0f" % (wo2["spread_khz"] if wo2 else -1))

    # Cross-correlation: a +60 kHz-shifted copy recovers the shift at high corr.
    nb = 1600
    rlo, rhi = 2420.0, 2460.0
    rf = lambda i: rlo + (i + 0.5) * (rhi - rlo) / nb
    def _spec(shift):
        s = [-90.0] * nb
        for i in range(nb):
            for ctr in (2432.0, 2437.0, 2448.0):
                d = abs(rf(i) - (ctr + shift))
                if d <= 5:
                    s[i] = max(s[i], -30.0 - max(0.0, (d - 3.0)) * 10.0)
        return s
    xc = _xcorr_offset(_spec(0.060), rlo, rhi, _spec(0.0), rlo, rhi)
    check("xcorr recovers +60 kHz shift", xc and abs(xc["offset_khz"] - 60) < 25,
          "%.0f kHz" % (xc["offset_khz"] if xc else 0))
    check("xcorr high correlation", xc and xc["corr"] > 0.9, "corr %.2f" % (xc["corr"] if xc else 0))
    check("xcorr None on noise", _xcorr_offset([-90.0] * nb, rlo, rhi, [-90.0] * 512, rlo, rhi) is None)

    # Pilot-tone offset: a strong bin ~+40 kHz off a 2437 MHz tone is located,
    # a fixed spur well outside the search window is ignored, flat noise -> None.
    tn = 2048
    tlo, thi = 2432.0, 2442.0                               # +-5 MHz window around 2437
    tfreq = lambda i: tlo + (i + 0.5) * (thi - tlo) / tn
    tr3 = [-85.0] * tn
    for i in range(tn):                                     # the real pilot: 2437.040 MHz
        if abs(tfreq(i) - 2437.040) <= 0.004:
            tr3[i] = -25.0
    for i in range(tn):                                     # a decoy spur 2.0 MHz away (outside ±400 kHz)
        if abs(tfreq(i) - 2439.0) <= 0.004:
            tr3[i] = -22.0
    to = _tone_offset(tr3, tlo, thi, 2_437_000_000, search_khz=400.0)
    check("tone offset finds the +40 kHz pilot (ignores far spur)",
          to and abs(to["offset_khz"] - 40) < 12, "%.1f kHz" % (to["offset_khz"] if to else 0))
    check("tone offset reports SNR", to and to["snr_db"] > 30, "%.0f" % (to["snr_db"] if to else 0))
    check("tone offset None on flat noise",
          _tone_offset([-85.0] * tn, tlo, thi, 2_437_000_000) is None)
    # Baseline subtraction: a broad ambient Wi-Fi hump peaks at +120 kHz (off the
    # pilot) in BOTH passes; the tone adds a spike at +40 kHz only in the second.
    # Raw max-hold would lock the ambient hump; the difference isolates the tone.
    base = [-85.0] * tn
    for i in range(tn):                                    # ambient hump centred +120 kHz
        base[i] = max(base[i], -40.0 - abs(tfreq(i) - 2437.120) * 120.0)
    raw = _tone_offset(base, tlo, thi, 2_437_000_000)      # no tone yet
    check("tone offset would mis-lock on a raw ambient hump",
          raw and abs(raw["offset_khz"] - 120) < 25, "%.0f" % (raw["offset_khz"] if raw else 0))
    toned = list(base)
    for i in range(tn):                                    # add the real pilot at +40 kHz
        if abs(tfreq(i) - 2437.040) <= 0.004:
            toned[i] = max(toned[i], -20.0)
    diff = [toned[i] - base[i] for i in range(tn)]
    dto = _tone_offset(diff, tlo, thi, 2_437_000_000, min_snr=6.0)
    check("tone offset (differenced) isolates the pilot from the ambient hump",
          dto and abs(dto["offset_khz"] - 40) < 12, "%.1f" % (dto["offset_khz"] if dto else 0))

    # --- probing another firmware (a Huginn) must end fast and be remembered ---
    if serial is not None:
        class _HuginnPort:                  # what a Huginn prints back
            def __init__(self, stuck=False):
                self.timeout, self.stuck, self.writes = 0.2, stuck, 0
            def write(self, b):
                self.writes += 1
                if self.stuck:              # input backed up: a bounded write times out
                    raise serial.SerialTimeoutException("Write timeout")
                return len(b)
            def flush(self): pass
            def readline(self):
                return b'{"type":"BLE","mac":"73:d2:44:4f:48:75","name":"","rssi":-73}\n'
            def reset_input_buffer(self): pass
            def close(self): pass
        real_open, saved = _open, dict(_not_sdr)
        try:
            hp = _HuginnPort()
            globals()["_open"] = lambda dev, timeout=_CMD_TIMEOUT: hp
            t0 = time.monotonic()
            got = _probe("/dev/selftest-huginn")
            check("probe: Huginn output -> not an ESP-SDR, after one write",
                  got is None and hp.writes == 1 and time.monotonic() - t0 < 1.0,
                  "writes=%d" % hp.writes)
            check("probe: Huginn verdict remembered (no re-probe each poll)",
                  _not_sdr.get("/dev/selftest-huginn", (0, ""))[1] == "Huginn",
                  str(_not_sdr.get("/dev/selftest-huginn")))
            # a silent port: remembered once settled, never while just plugged in
            import tempfile as _tf
            with _tf.NamedTemporaryFile() as fresh:
                silent = _HuginnPort(); silent.readline = lambda: b""
                globals()["_open"] = lambda dev, timeout=_CMD_TIMEOUT: silent
                _probe(fresh.name, attempts=1)
                check("probe: a just-plugged silent port is not written off yet",
                      fresh.name not in _not_sdr)
                st_old = time.time() - _SETTLE_S - 5
                real_key = globals()["_node_key"]
                globals()["_node_key"] = lambda d: (0, 0, st_old) if d == fresh.name else real_key(d)
                try:
                    _probe(fresh.name, attempts=1)
                    check("probe: a settled silent port is left alone for a while",
                          _not_sdr.get(fresh.name, (0, ""))[1] == "no ESP-SDR answer")
                finally:
                    globals()["_node_key"] = real_key
            sp = _HuginnPort(stuck=True)
            sp.readline = lambda: b""
            globals()["_open"] = lambda dev, timeout=_CMD_TIMEOUT: sp
            t0 = time.monotonic()
            ok_lease = _sync_lease(sp, timeout=0.6)
            check("lease: a port that stops reading gives up at the deadline (no hang)",
                  ok_lease is False and time.monotonic() - t0 < 2.0,
                  "%.2fs" % (time.monotonic() - t0))
        finally:
            globals()["_open"] = real_open
            _not_sdr.clear(); _not_sdr.update(saved)
        seen = {}

        class _Capture:                     # records how _open() builds the port
            def __init__(self, **kw):
                seen.update(kw)
                raise OSError("selftest: no device")
        real_serial = serial.Serial
        try:
            serial.Serial = _Capture
            try:
                _open("/dev/selftest-none")
            except OSError:
                pass
        finally:
            serial.Serial = real_serial
        check("_open() sets a write timeout", seen.get("write_timeout") == _WRITE_TIMEOUT,
              str(seen.get("write_timeout")))

    ok_all = all(x["ok"] for x in results)
    return {"ok": ok_all, "checks": results,
            "passed": sum(1 for x in results if x["ok"]), "total": len(results)}


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def _main(argv):
    import argparse
    ap = argparse.ArgumentParser(description="ESP-SDR spectrum/waterfall backend")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("detect")
    sp = sub.add_parser("spectrum")
    sp.add_argument("--band", default=_DEFAULT_BAND)
    sp.add_argument("--freq", type=float, default=None, help="centre MHz (overrides band)")
    sp.add_argument("--seconds", type=float, default=5.0)
    sub.add_parser("selftest")
    args = ap.parse_args(argv)

    if args.cmd == "detect" or not args.cmd:
        print(json.dumps(detect(), indent=2))
        return 0
    if args.cmd == "selftest":
        r = selftest()
        for c in r["checks"]:
            print(("  ok  " if c["ok"] else " FAIL ") + c["name"] +
                  (("  — " + c["detail"]) if c["detail"] else ""))
        print("%d/%d passed" % (r["passed"], r["total"]))
        return 0 if r["ok"] else 1
    if args.cmd == "spectrum":
        lo = hi = None
        if args.freq:
            lo, hi = args.freq - 40, args.freq + 40
        res = start(band=args.band, lo_mhz=lo, hi_mhz=hi)
        print("start:", json.dumps(res))
        if not res.get("ok"):
            return 1
        try:
            seq = 0
            deadline = time.time() + args.seconds
            while time.time() < deadline:
                time.sleep(0.5)
                d = get_frames(since=seq)
                for f in d["frames"]:
                    seq = f["seq"]
                    p = f["power"]
                    peak = max(range(len(p)), key=lambda i: p[i])
                    lo_m, hi_m = d["band_mhz"]
                    fmhz = lo_m + (hi_m - lo_m) * peak / len(p)
                    print("frame %4d  peak %6.1f dBFS @ %.1f MHz  floor %d" %
                          (seq, p[peak], fmhz, d["floor_dbm"]))
        finally:
            stop()
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
