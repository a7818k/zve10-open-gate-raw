"""E8136. Original AIF and RdcW reporting paths with native logger or discard."""

import hashlib
import json
import re
import struct
import unittest

from unicorn import UC_HOOK_CODE
from unicorn import arm_const as arm

from project_paths import PROJECT_ROOT
from tests import test_dfeout_output_units_linked as output
from tests.test_avcam_s2c_mif_and_isp_contracts import IMAGE_SHA256, _find_avcam_image


class AifStatusMessages(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        output.OutputUnits.setUpClass()

    def setUp(self):
        self.fx = output.OutputUnits()
        self.fx.setUp()

    def test_rdcw_status_reports(self):
        f = self.fx
        for ctor, entry, address, load, fmt in (
            (0x63786FB0, 0x63786568, 0xFC0A8014, 0x63CD9E1C, 0x63EF42A3),
            (0x63786FD0, 0x63786588, 0xFC0A8018, 0x63CD9E36, 0x63EF42B0),
        ):
            f.call(ctor, f.obj)
            self.assertEqual(f.word(f.word(f.obj) + 7 * 4), entry | 1)
            for status in (0x11111111, 0xEEEEEEEE):
                f.put(address, status)
                f.call(entry, f.obj)
                f.check_format(fmt)
                self.assertEqual(f.logs[-1][:2], (fmt, status & 3))
                self.assertEqual(f.machine.io, [(load, output.R, address, 4, status)])

    def test_aif_unaligned_parameter_reports(self):
        f = self.fx
        for entry, fmt in ((0x637802D0, 0x63EF2B6A), (0x63780344, 0x63EF2BC5)):
            for idx, bad in ((0, 1), (1, 0xFE)):
                f.call(0x637801CC, f.obj, 3, idx)
                f.call(entry, f.obj, bad)
                f.check_format(fmt)
                self.assertEqual(f.logs[-1], (fmt, f.word(f.obj + 4), f.vm.mem_read(f.obj + 8, 1)[0], bad))
                self.assertEqual(f.machine.io, [])

    def test_channel_zero_parameter_diagnostic(self):
        f = self.fx
        for value in (0x24, 0x55):
            payload = f.arg + 0x100
            f.put(payload + 0x0C, value)
            f.put(payload + 0x10, value + 1)
            f.call(0x637594E8, f.obj, f.arg, payload)
            f.check_format(0x63EE98B7)
            self.assertEqual(f.logs[-1][:4], (0x63EE98B7, 0, 0, value))
            self.assertTrue(f.machine.io)
            self.assertEqual({e[2] & ~4095 for e in f.machine.io}, {0xF3002000})

    def test_native_discard_keeps_its_operands(self):
        f = self.fx
        visits = []

        def observe(uc, _pc, _length, _data):
            visits.append(tuple(uc.reg_read(reg) for reg in
                                (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3)))

        f.vm.hook_add(UC_HOOK_CODE, observe, begin=0x63C154F4, end=0x63C154F4)
        f.vm.ctl_flush_tb()
        for mask in (1, 7):
            f.put(f.arg + 8, mask)
            visits.clear()
            self.assertEqual(f.call(0x639B1198, 0, f.arg), 0xFFFFFFF8)
            self.assertEqual(visits, [(0x63F3DED0, 0, mask, 0)])
        for old_handle in (0x1234, 0xFFFFFFFF):
            f.put(0x6436A8D8, 0x345)
            f.put(0x6436AB48, old_handle)
            visits.clear()
            self.assertEqual(f.call(0x639B13BC, 0), 0xFFFFFFFD)
            self.assertIn((0x63F3DFD1, 0, old_handle, 0x345), visits)
            self.assertEqual(f.word(0x6436A8D8), 0x22B)

    def test_standalone_window_scope(self):
        image = _find_avcam_image()
        self.assertIsNotNone(image)
        # Match either alignment, including words straddling a halfword boundary.
        for filename, digest in (
            ("av-cam.bin", IMAGE_SHA256),
            ("dfe_dat.bin", "703f457a480eee74d246e6df8b4f14ca83680ed64b016f1c0a96bed7993989d7"),
            ("dfe_app.bin", "8f9a8d3f8e270d959088c2cb4029b8a115be8d72c70cb18932f4772c27c3cd5f"),
            ("bonobo.bin", "a9e739bc28aa8431946a78bd4ed1c1b22ec04e2cb44197928356bf7f5753bc4f"),
            ("lif_app.bin", "5e1ebaa18e498e3265219c61ecf7866830d1aeed336d5ffecfbd905cc6e02386"),
        ):
            path = image.with_name(filename)
            if not path.is_file():
                self.skipTest(f"local ILCE-6400 companion {filename} required")
            data = path.read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
            matches = [struct.unpack_from("<I", data, m.start() - 2)[0] for m in re.finditer(b"\x0e\xfc", data)
                       if m.start() >= 2]
            self.assertFalse(any(0xFC0E1000 <= address < 0xFC0E2000 for address in matches), filename)
        capture = PROJECT_ROOT / "docs/dfeout-map/live-mmio-m-mode.jsonl"
        window, = [rec for line in capture.read_text().splitlines() if
                   (rec := json.loads(line)).get("page_pa") == "0xfc0e1000"]
        self.assertEqual((window["offset"], window["length"], window["sigbus"], window["nonzero_count"]),
                         ("0x100", 256, False, 0))
