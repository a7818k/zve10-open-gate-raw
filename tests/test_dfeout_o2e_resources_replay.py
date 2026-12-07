"""E8110: DFE resources, the default drive-mode -> resource lookup, and the stock start order per drive mode.

Original-code Unicorn replays on ILCE-6400 2.00 ``av-cam.bin`` (SHA-256 90d515cf...),
on the object graph of E8109:

* ``0x6377fce8`` constructs the 26 DFE resources (the channels of E8109). Each
  resource gets a type id and a fixed unit mask at ``+0x20``/``+0x28``. It makes no
  device access.
* ``0x637898ac(drive)`` returns the default resource for drive IDs 0..0x68. 19 IDs map
  to resources 0x36/0x37/0x38/0x39/0x48. This is the same mapping, with the same masks,
  as the ZV-E10 lookup ``0x637a6d78`` in ``verify_default_resources.py``.
* The static table ``0x6452c134`` pairs every mask bit with its unit object.
* Started through the channel start routine of E8109 with each default resource's own
  mask, the start leg arms OfSgc0, Img0 (where set) and Ifmt0/1. None of the default
  masks sets the RdcW0 AIF bits 21/22.

Boundaries: MMIO is RAM-backed (zero fill). Mask bits 13 (Ofmt_Mwrap 0/0), 20
(ZpdPre) and 23/24 (Aif type 4 channels 0/1) are set in the default masks, but
``0x6377f1d0`` does not start those units; where they start is not established here.
"""
from __future__ import annotations

import struct
import unittest

from tests import test_dfeout_o2b_outsgc_mwrap_replay as e8100
from tests.test_dfeout_o2e_channel_start_replay import API_START, _Graph
from tests.test_dfeout_o2b_outsgc_mwrap_replay import SCRATCH_BASE

RESOURCE_INIT = 0x6377FCE8  # the indexed function start 0x6377fcec is two instructions late
DEFAULT_RESOURCE_LOOKUP = 0x637898AC
RESOURCE_TABLE = 0x6452C244
BIT_REGISTRY = 0x6452C134
ID_UNASSIGNED = 0x00FFFFFF

# type -> (unit mask, last constructor argument) for all 26 resources
RESOURCES = {
    0x25: (0x00100002, 0x0), 0x28: (0x18500022, 0x1), 0x2F: (0x00200001, 0x5), 0x32: (0x00400002, 0x9),
    0x34: (0x00600003, 0xD), 0x36: (0x00002101, 0x0), 0x37: (0x00102101, 0x0), 0x38: (0x01802111, 0x0),
    0x39: (0x01902111, 0x0), 0x3A: (0x01802151, 0x0), 0x3B: (0x03B22111, 0x3), 0x3C: (0x03B22151, 0x3),
    0x3D: (0x1BF22133, 0x3), 0x3E: (0x02722103, 0x1), 0x3F: (0x1C044220, 0x1), 0x40: (0x1C044260, 0x1),
    0x41: (0x18102122, 0x0), 0x42: (0x03822114, 0x3), 0x43: (0x01D02113, 0x9), 0x44: (0x1C044228, 0x1),
    0x45: (0x18502122, 0x1), 0x46: (0x04044200, 0x1), 0x47: (0x01902151, 0x0), 0x48: (0x00102103, 0x0),
    0x49: (0x03A22111, 0x3), 0x4A: (0x1990A333, 0x0),
}

# drive ID -> default resource (all other IDs 0..255 return 0)
DEFAULT_RESOURCE = {
    0x00: 0x39, 0x04: 0x39, 0x15: 0x37, 0x16: 0x39, 0x17: 0x39, 0x18: 0x39, 0x1A: 0x36, 0x1B: 0x37,
    0x1C: 0x38, 0x1D: 0x36, 0x1E: 0x37, 0x2B: 0x39, 0x38: 0x37, 0x3A: 0x39, 0x3F: 0x48, 0x47: 0x39,
    0x56: 0x48, 0x58: 0x39, 0x68: 0x39,
}

# vptr -> class (RTTI of the vtable)
VPTR_CLASS = {
    0x644FADE0: "Ifmt", 0x644FAE68: "IfmtSub", 0x644FACC0: "ZpdPre", 0x644FAED0: "Img", 0x644FAF60: "Nr",
    0x644FAD30: "CamAif", 0x644FAFD8: "Ofmt", 0x644FB038: "Ofmt_Swrap", 0x644FAFA0: "Ofmt_Mwrap",
    0x644FB180: "TrsSgc",
}

# mask bit -> unit class, as paired in the table at 0x6452c134
BIT_UNIT = {
    0: "Ifmt", 1: "Ifmt", 2: "IfmtSub", 3: "IfmtSub", 4: "Img", 5: "Img", 6: "Nr",
    8: "Ofmt", 9: "Ofmt", 10: "Ofmt", 11: "Ofmt_Swrap", 12: "Ofmt_Swrap",
    13: "Ofmt_Mwrap", 14: "Ofmt_Mwrap", 15: "Ofmt_Mwrap", 16: "Ofmt_Mwrap",
    17: "TrsSgc", 18: "TrsSgc", 19: "TrsSgc", 20: "ZpdPre",
    21: "CamAif", 22: "CamAif", 23: "CamAif", 24: "CamAif", 25: "CamAif", 26: "CamAif", 27: "CamAif", 28: "CamAif",
}

# Mask-bit getters (channel, n) -> bit, emulated against single-bit masks.
GETTERS = {
    0x63CD63FE: [0, 1], 0x63CD68D0: [2, 3], 0x63CD641A: [4, 5], 0x63CD68EC: [6], 0x63CD6436: [8, 9, 10],
    0x63CD68FA: [11, 12], 0x63CD6916: [13, 15], 0x63CD695A: [17, 18, 19], 0x63CD6980: [20],
    0x63CD67B6: [21, 22], 0x63CD67D2: [23, 24, 25, 26, 27, 28],
}

# Start-leg writes of 0x6377f1d0 for each default resource (and the standalone RAW resource 0x2f).
START_ORDER = {
    0x36: [0xFC0AD610, 0xFC0A1310, 0xFC0A1210],
    0x37: [0xFC0AD610, 0xFC0A1310, 0xFC0A1210],
    0x38: [0xFC0AD610, 0xFC0A1410, 0xFC0A1310, 0xFC0A1210],
    0x39: [0xFC0AD610, 0xFC0A1410, 0xFC0A1310, 0xFC0A1210],
    0x48: [0xFC0AD610, 0xFC0A1310, 0xFC0A1210, 0xFC0A2310, 0xFC0A2210],
    0x2F: [0xFC0A9200, 0xFC0A1310, 0xFC0A1210],
}


class TestDfeoutO2eResourcesReplay(unittest.TestCase):
    blob: bytes = b""

    @classmethod
    def setUpClass(cls) -> None:
        e8100.TestDfeoutO2bOutSgcMwrapReplay.setUpClass()
        cls.blob = e8100.TestDfeoutO2bOutSgcMwrapReplay.blob

    def _u32(self, va: int) -> int:
        return struct.unpack_from("<I", self.blob, va - 0x635C6000)[0]

    def _graph(self) -> _Graph:
        g = _Graph(self.blob)
        g.call4("resources", RESOURCE_INIT)
        return g

    def _resources(self, g: _Graph) -> dict[int, int]:
        return {g.m.u32(ch + 4): ch for ch in (g.m.u32(RESOURCE_TABLE + 4 * i) for i in range(26))}

    def test_resource_constructor(self) -> None:
        g = self._graph()
        self.assertEqual(g.seq, [])
        self.assertEqual({va for lab, va, _r in g.m.stub_hits if lab == "resources"}, set())
        got = {}
        for rid, ch in self._resources(g).items():
            self.assertEqual(g.m.u32(ch), ID_UNASSIGNED)
            self.assertEqual(g.m.u32(ch + 0x20), g.m.u32(ch + 0x28))
            self.assertEqual((g.m.u32(ch + 8), g.m.u32(ch + 0xC), g.m.u32(ch + 0x2C)), (0xAF, 0xAF, 1))
            got[rid] = (g.m.u32(ch + 0x28), g.m.u32(ch + 0x24))
        self.assertEqual(got, RESOURCES)

    def test_default_resource_lookup(self) -> None:
        g = self._graph()
        for drive in range(256):
            self.assertEqual(g.call4("lookup", DEFAULT_RESOURCE_LOOKUP, drive), DEFAULT_RESOURCE.get(drive, 0), hex(drive))
        self.assertEqual(g.seq, [])
        self.assertEqual({va for lab, va, _r in g.m.stub_hits if lab == "lookup"}, set())
        for rid in set(DEFAULT_RESOURCE.values()):
            self.assertEqual(RESOURCES[rid][0] & (3 << 21), 0, hex(rid))  # no RdcW0 AIF channel

    def test_bit_registry_names_every_mask_bit(self) -> None:
        g = self._graph()
        pairs, va = {}, BIT_REGISTRY
        while self._u32(va + 4):
            bit, obj = self._u32(va), self._u32(va + 4)
            self.assertEqual(bin(bit).count("1"), 1)
            pairs[bit.bit_length() - 1] = VPTR_CLASS[g.m.u32(obj)]
            va += 8
        self.assertEqual(pairs, BIT_UNIT)

    def test_mask_getters_agree_with_the_registry(self) -> None:
        g = self._graph()
        ch = SCRATCH_BASE + 0x20000
        for getter, bits in GETTERS.items():
            for n, bit in enumerate(bits):
                for probe in range(32):
                    g.m.mu.mem_write(ch, bytes(0x40))
                    g.m.w32(ch + 0x28, 1 << probe)
                    self.assertEqual(g.call4("getter", getter, ch, n), int(probe == bit), (hex(getter), n, probe))
        self.assertEqual({b for bits in GETTERS.values() for b in bits}, set(BIT_UNIT) - {14, 16})

    def test_stock_start_order_per_default_resource(self) -> None:
        for rid, expected in START_ORDER.items():
            g = self._graph()
            ch = self._resources(g)[rid]
            g.m.w32(ch, 0)  # the channel id the driver API Start looks up
            flags = SCRATCH_BASE + 0x12000
            g.m.mu.mem_write(flags, bytes(16))
            self.assertEqual(g.call4("start", API_START, 0, flags, 0), 0)
            self.assertEqual([(a, v) for _u, a, v in g.writes()], [(a, 1) for a in expected], hex(rid))


if __name__ == "__main__":
    unittest.main()
