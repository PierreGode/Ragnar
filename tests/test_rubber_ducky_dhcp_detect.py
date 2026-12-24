"""Tests for Phase-2 DHCP fingerprinting + LED/DHCP fusion (synthetic frames)."""

import os
import struct
import sys
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
for cand in (os.path.join(HERE, "..", "python"), os.path.join(HERE, "..")):
    if os.path.exists(os.path.join(cand, "rubber_ducky.py")):
        sys.path.insert(0, os.path.abspath(cand))
        break

import rubber_ducky as rd  # noqa: E402

MAC = bytes([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])


def build_dhcp(mac=MAC, msg_type=1, vendor=b'', hostname=b'', prl=()):
    bootp = bytearray(240)
    bootp[0] = 1            # BOOTREQUEST
    bootp[1] = 1            # Ethernet
    bootp[2] = 6            # hlen
    bootp[3] = 0
    bootp[4:8] = struct.pack('>I', 0x1234)
    bootp[10:12] = b'\x80\x00'          # broadcast flag
    bootp[28:34] = mac
    bootp[236:240] = b'\x63\x82\x53\x63'
    opts = bytearray()
    opts += bytes([53, 1, msg_type])
    if prl:
        opts += bytes([55, len(prl)]) + bytes(prl)
    if vendor:
        opts += bytes([60, len(vendor)]) + vendor
    if hostname:
        opts += bytes([12, len(hostname)]) + hostname
    opts += b'\xff'
    return bytes(bootp) + bytes(opts)


def build_frame(dhcp, ethertype=0x0800, proto=17, sport=68, dport=67):
    udp = struct.pack('>HHHH', sport, dport, 8 + len(dhcp), 0) + dhcp
    ip = bytearray(20)
    ip[0] = 0x45
    ip[2:4] = struct.pack('>H', 20 + len(udp))
    ip[8] = 64
    ip[9] = proto
    ip[12:16] = b'\x00\x00\x00\x00'
    ip[16:20] = b'\xff\xff\xff\xff'
    eth = b'\xff' * 6 + MAC + struct.pack('>H', ethertype)
    return eth + bytes(ip) + udp


class ParseTest(unittest.TestCase):
    def test_parses_discover_options(self):
        fp = rd.parse_dhcp_discover(build_dhcp(
            vendor=b'MSFT 5.0', hostname=b'DESKTOP-1',
            prl=[1, 3, 6, 15, 249]))
        self.assertEqual(fp['message_type'], 1)
        self.assertEqual(fp['vendor_class'], 'MSFT 5.0')
        self.assertEqual(fp['hostname'], 'DESKTOP-1')
        self.assertEqual(fp['prl'], [1, 3, 6, 15, 249])
        self.assertEqual(fp['mac'], '02:11:22:33:44:55')

    def test_rejects_non_dhcp(self):
        self.assertIsNone(rd.parse_dhcp_discover(b'\x00' * 300))
        self.assertIsNone(rd.parse_dhcp_discover(b'short'))

    def test_rejects_server_reply(self):
        reply = bytearray(build_dhcp(vendor=b'MSFT 5.0'))
        reply[0] = 2  # BOOTREPLY, not a client DISCOVER
        self.assertIsNone(rd.parse_dhcp_discover(bytes(reply)))

    def test_truncated_option_is_ignored_without_error(self):
        payload = build_dhcp(vendor=b'MSFT 5.0', prl=[1, 3, 249])
        # Cut in the middle of the Option 60 value.
        truncated = payload[:240] + bytes([53, 1, 1, 60, 20]) + b'MSFT'
        fp = rd.parse_dhcp_discover(truncated)
        self.assertIsNotNone(fp)
        self.assertEqual(fp['message_type'], 1)
        self.assertEqual(fp['vendor_class'], '')


class ClassifyTest(unittest.TestCase):
    def _classify(self, **kw):
        return rd.classify_dhcp_fingerprint(rd.parse_dhcp_discover(build_dhcp(**kw)))

    def test_msft_vendor_is_windows_high(self):
        got = self._classify(vendor=b'MSFT 5.0', prl=[1, 3, 6, 15, 43, 249])
        self.assertEqual(got['os'], 'windows')
        self.assertEqual(got['confidence'], 'high')

    def test_apple_vendor_is_macos_high(self):
        got = self._classify(vendor=b'com.apple', prl=[1, 3, 6, 15])
        self.assertEqual(got['os'], 'macos')
        self.assertEqual(got['confidence'], 'high')

    def test_apple_bsdp_vendor_is_macos_high(self):
        # macOS commonly sends Option 60 "AAPLBSDPC" with the Apple PRL.
        got = self._classify(vendor=b'AAPLBSDPC',
                             prl=[1, 3, 6, 15, 119, 95, 252, 44, 46])
        self.assertEqual(got['os'], 'macos')
        self.assertEqual(got['confidence'], 'high')

    def test_linux_client_vendor(self):
        got = self._classify(vendor=b'dhcpcd-10.0', prl=[1, 3, 6, 252])
        self.assertEqual(got['os'], 'linux')

    def test_isc_dhcp_vendor_is_linux(self):
        got = self._classify(vendor=b'isc-dhcp-client', prl=[1, 3, 6])
        self.assertEqual(got['os'], 'linux')

    def test_cisco_vendor_is_not_linux(self):
        got = self._classify(vendor=b'Cisco Systems', prl=[1, 3, 6, 15])
        self.assertNotEqual(got['os'], 'linux')

    def test_weak_signals_are_guess_not_os(self):
        got = self._classify(prl=[1, 3, 6, 252, 119])
        self.assertEqual(got['os'], 'unknown')
        self.assertIn(got['guess'], ('linux', None))


class ObserverTest(unittest.TestCase):
    def test_process_frame_records_latest(self):
        obs = rd.DhcpFingerprintObserver(interfaces=('usb0',))
        frame = build_frame(build_dhcp(vendor=b'MSFT 5.0', hostname=b'WIN'))
        record = obs._process_frame(frame, 'usb1')
        self.assertIsNotNone(record)
        self.assertEqual(record['os'], 'windows')
        self.assertEqual(record['iface'], 'usb1')
        with mock.patch.object(obs, '_carrier_state', return_value=None):
            latest = obs.latest()
        self.assertEqual(latest['mac'], '02:11:22:33:44:55')

    def test_latest_ignores_stale_records(self):
        obs = rd.DhcpFingerprintObserver(interfaces=('usb0',))
        frame = build_frame(build_dhcp(vendor=b'MSFT 5.0', hostname=b'WIN'))
        record = obs._process_frame(frame, 'usb1')
        record['ts'] = time.time() - 1000
        self.assertIsNone(obs.latest(max_age=300))

    def test_latest_drops_records_for_link_down_interface(self):
        obs = rd.DhcpFingerprintObserver(interfaces=('usb0',))
        frame = build_frame(build_dhcp(vendor=b'MSFT 5.0', hostname=b'WIN'))
        obs._process_frame(frame, 'usb1')
        with mock.patch.object(obs, '_carrier_state', return_value=False):
            self.assertIsNone(obs.latest(max_age=300))
        self.assertEqual(obs._latest, {})

    def test_non_discover_and_noise_ignored(self):
        obs = rd.DhcpFingerprintObserver()
        self.assertIsNone(obs._process_frame(
            build_frame(build_dhcp(msg_type=3)), 'usb0'))       # REQUEST
        self.assertIsNone(obs._process_frame(
            build_frame(build_dhcp(), proto=6), 'usb0'))        # TCP
        self.assertIsNone(obs._process_frame(b'\x00' * 10, 'usb0'))
        self.assertIsNone(obs.latest())

    def test_start_without_gadget_interface_keeps_hotplug_retry(self):
        obs = rd.DhcpFingerprintObserver(interfaces=('ragnar-no-such-usb9',))
        try:
            self.assertTrue(obs.start())
            self.assertTrue(obs._started)
            self.assertIsNotNone(obs._monitor)
            self.assertTrue(obs._monitor.is_alive())
            self.assertEqual(obs.active_interfaces, ())
            self.assertIn('no gadget interface', obs.start_error or '')
        finally:
            obs.stop()
        self.assertFalse(obs._started)
        self.assertIsNone(obs._monitor)


def _led(os_class, likely_macos=False):
    return {'os': os_class, 'likely_macos': likely_macos,
            'responded': os_class == 'windows_or_linux',
            'toggled': os_class == 'windows_or_linux',
            'reports': [1, 0] if os_class == 'windows_or_linux' else [],
            'evidence': ['led-evidence']}


def _dhcp(os_class, guess=None, conf='high'):
    return {'os': os_class, 'guess': guess, 'confidence': conf,
            'evidence': ['dhcp-evidence']}


class FuseTest(unittest.TestCase):
    def test_led_plus_msft_is_windows_high(self):
        got = rd.fuse_os_evidence(_led('windows_or_linux'), _dhcp('windows'))
        self.assertEqual((got['os'], got['confidence']), ('windows', 'high'))

    def test_led_plus_linux_dhcp_is_linux(self):
        got = rd.fuse_os_evidence(_led('windows_or_linux'), _dhcp('linux'))
        self.assertEqual(got['os'], 'linux')

    def test_led_silent_plus_apple_is_macos(self):
        got = rd.fuse_os_evidence(_led('unknown', likely_macos=True), _dhcp('macos'))
        self.assertEqual(got['os'], 'macos')

    def test_conflict_is_unknown(self):
        got = rd.fuse_os_evidence(_led('windows_or_linux'), _dhcp('macos'))
        self.assertEqual(got['os'], 'unknown')

    def test_led_only_unchanged(self):
        got = rd.fuse_os_evidence(_led('windows_or_linux'), None)
        self.assertEqual(got['os'], 'windows_or_linux')
        self.assertIsNone(got['dhcp'])

    def test_dhcp_only(self):
        got = rd.fuse_os_evidence(_led('unknown', likely_macos=True), _dhcp('windows'))
        self.assertEqual(got['os'], 'windows')

    def test_missing_hid_node_still_uses_dhcp_evidence(self):
        record = {'os': 'windows', 'guess': 'windows', 'confidence': 'high',
                  'evidence': ['dhcp-evidence'], 'mac': '02:11:22:33:44:55'}
        fake = mock.Mock()
        fake.latest.return_value = record
        with mock.patch.object(rd, 'get_dhcp_observer', return_value=fake):
            got = rd.detect_host_os('/nonexistent/hidg-test-node')
        self.assertFalse(got['success'])
        self.assertIn('not found', got['error'])
        self.assertEqual(got['os'], 'windows')
        self.assertEqual(got['confidence'], 'high')
        self.assertIsNotNone(got['dhcp'])


if __name__ == '__main__':
    unittest.main()
