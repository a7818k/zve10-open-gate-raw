"""E8140. Distinguish the link diagnostic bit from its unobserved hardware latch."""

import hashlib
import json
import struct
import unittest

from unicorn import UC_HOOK_CODE
from unicorn import arm_const as arm

from elftools.elf.elffile import ELFFile

from project_paths import PROJECT_ROOT
from tests.test_avcam_s2c_mif_and_isp_contracts import _find_avcam_image
from tests import test_dfeout_output_units_linked as output


class LinkFlagObservations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        output.OutputUnits.setUpClass()

    def test_native_link_clear_and_report(self):
        f = output.OutputUnits()
        f.setUp()
        samples = []

        def observe(uc, _pc, _width, _data):
            if uc.reg_read(arm.UC_ARM_REG_R0) == 0x63EF343C:
                samples.append(f.word(uc.reg_read(arm.UC_ARM_REG_SP) + 0x14))

        f.vm.hook_add(UC_HOOK_CODE, observe, begin=0x6393FF0C, end=0x6393FF0C)
        f.vm.ctl_flush_tb()
        for index in (0, 1):
            bias = 0xFC000000 + 0x1000*index
            address = bias + 0xA13DC
            f.construct(0x63783B84, 0x644FAD60, index, bias)
            for before in (0x12345678, 0x12345679):
                f.put(address, before)
                samples.clear()
                f.slot(7)
                f.check_format(0x63EF343C)
                self.assertEqual(samples, [before & 1])
                self.assertEqual([e for e in f.machine.io if e[2] == address],
                                 [(0x63783ADE, output.R, address, 4, before)])
                f.slot(0)
                self.assertEqual(f.machine.io[-1], (0x63783AEE, output.W, address, 4, 0))
                self.assertEqual(f.word(address), 0)

    def test_stock_m_mode_windows(self):
        windows = [json.loads(line) for line in
                   (PROJECT_ROOT / "docs/dfeout-map/live-mmio-m-mode.jsonl").read_text().splitlines()]

        def captured(address):
            for row in windows:
                page, start = int(row["page_pa"], 16), int(row["offset"], 16)
                if page + start <= address and address + 4 <= page + start + row["length"]:
                    self.assertFalse(row["sigbus"])
                    values = {int(w["off"], 16): int(w["val"], 16) for w in row["nonzero_words"]}
                    return values.get(address-page, 0)
            return None

        self.assertEqual(captured(0xFC0A13DC), 0)
        self.assertEqual(captured(0xFC0A112C), 0x10001)
        self.assertEqual(captured(0xFC0A7000), 0x10001)
        self.assertEqual((captured(0xFC0A9200), captured(0xFC0A9210)), (0, 0))
        self.assertIsNone(captured(0xFC0AD64C))

    def test_application_load_segments(self):
        app = _find_avcam_image().parents[1] / "nflasha15_unpacked"
        if not (app / "bin/im.elf").is_file():
            self.skipTest("local ILCE-6400 application partition required")
        self.assertEqual(hashlib.sha256((app / "bin/im.elf").read_bytes()).hexdigest(),
                         "866729eb0bc1e6f5aba04d8bf8e45491985afe89a078ccb106a1ce2476865225")
        addresses = (0xFC0A13DC, 0xFC0A23DC, 0xFC0AD64C, 0x63EF343C, 0x63783BCD)
        count = 0
        for path in app.rglob("*"):
            if not path.is_file():
                continue
            with path.open("rb") as stream:
                if stream.read(4) != b"\x7fELF":
                    continue
                stream.seek(0)
                elf = ELFFile(stream)
                if elf["e_type"] not in ("ET_EXEC", "ET_DYN"):
                    continue
                count += 1
                for segment in elf.iter_segments():
                    if segment["p_type"] == "PT_LOAD":
                        data = segment.data()
                        for address in addresses:
                            self.assertEqual(data.find(struct.pack("<I", address)), -1, (path.name, hex(address)))
        self.assertEqual(count, 223)

    def test_output_format_and_suffix_references(self):
        data = _find_avcam_image().read_bytes()
        base, start, stop = 0x635C6000, 0x63EF28AD, 0x63EF28CA
        self.assertEqual(data[start - base - 1], 0)
        self.assertEqual(data.index(0, start - base), stop - base - 1)
        self.assertEqual(data.count(data[start - base:stop - base]), 1)
        for va in range(start, stop):
            for reference in (va, va - base, (va - 0x645A21E4) & 0xFFFFFFFF):
                self.assertEqual(data.find(struct.pack("<I", reference)), -1, hex(reference))

        # Test literal loads and same-register Thumb PC additions over a short
        # forward window. The adjacent string provides a known positive control.
        hits = []
        for pos in range(0, 0x63DD6000 - base - 4, 2):
            h, h2 = struct.unpack_from("<HH", data, pos)
            pc = (pos + 4) & ~3
            if h >> 11 == 9:
                reg, literal = (h >> 8) & 7, pc + 4*(h & 255)
            elif h in (0xF8DF, 0xF85F):
                reg = h2 >> 12
                literal = pc + (h2 & 4095)*(1 if h == 0xF8DF else -1)
            else:
                continue
            if literal < 0:
                continue
            value = struct.unpack_from("<I", data, literal)[0]
            candidate = (base + pos + 4 + value) & 0xFFFFFFFF
            if not start - 96 <= candidate <= stop:
                continue
            add_reg_pc = 0x4478 | (reg & 7) | ((reg & 8) << 4)
            for forward in range(2, 98, 2):
                address = candidate + forward
                if start <= address <= stop and struct.unpack_from("<H", data, pos + forward)[0] == add_reg_pc:
                    hits.append((base + pos, base + pos + forward, address))
        self.assertEqual(hits, [(0x6377EF6E, 0x6377EF70, stop)])
