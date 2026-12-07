"""Pure helpers of tools.research.qemu_pc_remote_ptp (no QEMU is started)."""
import struct
import unittest

from unittest import mock

from tools.research.qemu_pc_remote_ptp import (
    MENU_STEPS, PTP_HEADER, PtpSession, changed_properties, control_steps, device_operations,
    parse_control, rung_checks, sony_ext_info)
from tools.research.qemu_wbi_media_flows import _load_rear_panel


def ptp_string(text):
    raw = (text + '\0').encode('utf-16-le')
    return bytes([len(raw) // 2]) + raw


class FakeHost:
    """Replays IN packets and records OUT packets; stands in for the virtual host socket."""

    def __init__(self, packets):
        self.packets, self.sent = list(packets), []

    def bulk_in(self, endpoint):
        return self.packets.pop(0)

    def bulk_out(self, endpoint, data):
        self.sent.append(data)

    def bulk_out_transfer(self, endpoint, data, max_packet=512, send_zlp=False):
        for offset in range(0, len(data), max_packet):
            self.sent.append(data[offset:offset + max_packet])


class QemuPcRemotePtpHelpers(unittest.TestCase):
    def test_menu_uses_rear_panel_controls_only(self):
        keys = _load_rear_panel().KEYS
        for tag, presses in MENU_STEPS:
            self.assertTrue(presses, tag)
            for name in presses:
                self.assertIn(name, keys, tag)

    def test_device_operations_reads_the_first_code_array(self):
        payload = (struct.pack('<HIH', 100, 0x11, 100) + ptp_string('Sony PTP Extensions')
                   + struct.pack('<H', 0) + struct.pack('<I', 3) + struct.pack('<3H', 0x1001, 0x1002, 0x9209))
        self.assertEqual(device_operations(payload), [0x1001, 0x1002, 0x9209])

    def test_sony_ext_info_counts_and_rejects_trailing_bytes(self):
        payload = struct.pack('<H', 0xC8) + struct.pack('<I2H', 2, 0x5005, 0xD221) + struct.pack('<IH', 1, 0xD2C1)
        self.assertEqual(sony_ext_info(payload), {'version': 0xC8, 'properties': 2, 'controls': 1})
        with self.assertRaises(ValueError):
            sony_ext_info(payload + b'\0')

    def test_transaction_joins_a_fragmented_data_phase_and_checks_the_response(self):
        data = PTP_HEADER.pack(PTP_HEADER.size + 600, 2, 0x9209, 3) + bytes(600)
        response = PTP_HEADER.pack(PTP_HEADER.size, 3, 0x2001, 3)
        host = FakeHost([data[:512], data[512:], response])
        ptp = PtpSession(host, 4, 3)
        ptp.tid = 3
        self.assertEqual(ptp.transact(0x9209), (0x2001, bytes(600)))
        self.assertEqual(host.sent, [PTP_HEADER.pack(PTP_HEADER.size, 1, 0x9209, 3)])
        self.assertEqual(ptp.tid, 4)
        stale = FakeHost([PTP_HEADER.pack(PTP_HEADER.size, 3, 0x2001, 9)])
        with self.assertRaises(ValueError):
            PtpSession(stale, 4, 3).transact(0x1001)

    def test_rungs_need_a_changed_value_read_back(self):
        report = {
            'registers_vbus': {'DCTL': '0x80000000'},
            'enumeration': {'device_hex': '12010002000000404c05aa0c000101020301',
                            'get_configuration_hex': '01'},
            'endpoints': {'bulk_out': 4, 'bulk_in': 3},
            'ptp': {'GetDeviceInfo': {'response': '0x2001', 'model': 'ILCE-6400'},
                    'OpenSession': '0x2001',
                    **{f'SDIOConnect{i}': {'response': '0x2001'} for i in (1, 2, 3)},
                    'GetExtDeviceInfo': {'properties': 45},
                    'GetAllDevicePropData': {'count': 62},
                    'SetControlDeviceA_white_balance': {'response': '0x2001', 'before': 2,
                                                        'requested': 6, 'after': 6},
                    'GetObject_live_view': {'response': '0x2001', 'jpeg_soi_at': 136}},
        }
        self.assertTrue(all(rung_checks(report).values()))
        report['ptp']['SetControlDeviceA_white_balance']['before'] = 6
        self.assertFalse(rung_checks(report)['e_set_control_read_back'])
        self.assertFalse(any(rung_checks({}).values()))

    def test_parse_control(self):
        self.assertEqual(parse_control('D2C3:2'), (0xD2C3, 2))
        self.assertEqual(parse_control('0xd2cd:1'), (0xD2CD, 1))
        for bad in ('D2C3', 'D2C3:70000', '1D2C3:1', 'D2C3:-1'):
            with self.assertRaises(ValueError):
                parse_control(bad)

    def test_control_steps_send_two_byte_payloads_and_report_changes(self):
        class FakePtp:
            def __init__(self):
                self.calls, self.ael = [], 1

            def transact(self, code, params=(), data_out=None):
                self.calls.append((code, params, data_out))
                if code == 0x9207:
                    self.ael = 2 if data_out == struct.pack('<H', 2) else 1
                    return 0x2001, None
                return 0x2001, b'props'

        ptp = FakePtp()
        tags = []
        with mock.patch('tools.research.qemu_pc_remote_ptp.parse_properties',
                        side_effect=lambda data: {0xD217: {'current': ptp.ael}}), \
                mock.patch('tools.research.qemu_pc_remote_ptp.time.sleep'):
            steps = control_steps(ptp, [(0xD2C3, 2), (0xD2C3, 1)], settle=0, screen=tags.append)
        sent = [c for c in ptp.calls if c[0] == 0x9207]
        self.assertEqual(sent, [(0x9207, (0xD2C3,), b'\x02\x00'), (0x9207, (0xD2C3,), b'\x01\x00')])
        self.assertEqual(tags, ['control-01-d2c3-2', 'control-02-d2c3-1'])
        self.assertEqual([s['changed'] for s in steps], [{'0xd217': [1, 2]}, {'0xd217': [2, 1]}])
        self.assertEqual(changed_properties({1: {'current': 5}}, {1: {'current': 5}}), {})


if __name__ == '__main__':
    unittest.main()
