"""Tests for the dfeout object-base origins (tools/research/dfeout_objbase.py).

The synthetic cases run without firmware (CI). The last class needs the local
ILCE-6400 2.00 av-cam.bin and pins the E8100/E8101/E8102 counts.
"""
from __future__ import annotations

import hashlib
import struct
import unittest
from pathlib import Path

from tools.research import dfeout_domains as domains
from tools.research import dfeout_objbase as ob

BASE = 0x10000000
ROOT = Path(__file__).resolve().parents[1]
AVCAM = (ROOT / "firmware" / "extracted_a6400" / "firmware.tar_unpacked" / "0700_part_image" / "dev"
         / "nflasha3_unpacked" / "av-cam.bin")
AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"


def _image(size: int = 0x400) -> bytearray:
    return bytearray(size)


def _put(img: bytearray, off: int, *words: int) -> None:
    struct.pack_into(f"<{len(words)}I", img, off, *words)


class TestScriptSites(unittest.TestCase):
    def test_only_scripts_in_declared_header_slots_become_sites(self) -> None:
        img = _image()
        # 0x100: script in header slot +0x08 (one pair off the target pages).
        _put(img, 0x100, 0xFC0A1304, 7, 0xFC0AD0D0, 0, 0xFC0A1308, 3, 0)
        # 0x140: referenced script in a slot not passed to script_sites (+0x00) -> lead only.
        _put(img, 0x140, 0xFC0A1208, 1, 0)
        # 0x160: script nothing points at -> ignored entirely.
        _put(img, 0x160, 0xFC0A1210, 9, 0)
        # 0x180: unterminated run -> ignored.
        _put(img, 0x180, 0xFC0A7018, 1, 0x12345678)
        header = 0x300
        _put(img, header + 0x00, BASE + 0x140)
        _put(img, header + 0x08, BASE + 0x100)
        _put(img, 0x380, BASE + 0x180)
        slots = (ob.HeaderSlot(0x08, 0, "synthetic", ()),)
        sites, stats = ob.script_sites(bytes(img), BASE, [BASE + header], slots)
        self.assertEqual((stats.scripts, stats.script_pairs_on_target), (1, 2))
        self.assertEqual(stats.script_slots, {"+0x08": 1})
        self.assertEqual(stats.script_leads, {"0xfc0a1000": 1})
        self.assertEqual([(s.function_va, s.site_va, s.address, s.kind, s.width, s.value) for s in sites], [
            (ob.SCRIPT_PLAYER, BASE + 0x100, 0xFC0A1304, "write", 4, 7),
            (ob.SCRIPT_PLAYER, BASE + 0x110, 0xFC0A1308, "write", 4, 3),
        ])

    def test_header_lookup_replay(self) -> None:
        img = _image()
        # 0x00: cmp r1,#1 ; ite eq ; ldreq r0,[pc,#4] ; ldrne r0,[pc,#8] ; bx lr ; nop
        #       .word header_a ; .word header_b      (both 4-aligned literal slots)
        struct.pack_into("<6H", img, 0x00, 0x2901, 0xBF0C, 0x4801, 0x4802, 0x4770, 0xBF00)
        _put(img, 0x0C, BASE + 0x200, BASE + 0x280)
        headers, failed = ob.header_records(bytes(img), BASE, BASE, range(4))
        self.assertEqual(failed, [])
        self.assertEqual(headers, [BASE + 0x200, BASE + 0x280])
        # A "lookup" that reads device memory is rejected for every ID.
        img2 = _image()
        # ldr r1,[pc,#4] ; ldr r0,[r1] ; bx lr ; nop ; .word 0xFC0A0000
        struct.pack_into("<4H", img2, 0x00, 0x4901, 0x6808, 0x4770, 0xBF00)
        _put(img2, 0x08, 0xFC0A0000)
        headers, failed = ob.header_records(bytes(img2), BASE, BASE, range(3))
        self.assertEqual((headers, failed), ([], [0, 1, 2]))


class TestReplaySites(unittest.TestCase):
    def _synthetic(self) -> tuple[bytes, ob.ObjectClass]:
        img = _image()
        # ctor @0x00: ldr r1,[pc,#4] ; str r1,[r0,#4] ; bx lr ; nop ; .word 0xFC0A7000
        struct.pack_into("<4H", img, 0x00, 0x4901, 0x6041, 0x4770, 0xBF00)
        _put(img, 0x08, 0xFC0A7000)
        # method @0x10: ldr r0,[r0,#4] ; movs r1,#1 ; str r1,[r0,#0x10] ; ldr r2,[r0,#0x14]
        #               ldr r1,[r0,#0x18] ; adds r1,#1 ; str r1,[r0,#0x18] ; bx lr
        struct.pack_into("<8H", img, 0x10, 0x6840, 0x2101, 0x6101, 0x6942, 0x6981, 0x3101, 0x6181, 0x4770)
        _put(img, 0x40, BASE + 0x10 | 1)  # vtable slot 0
        cls = ob.ObjectClass(name="synthetic", ctor=BASE, vtable=BASE + 0x40, instances=((0,),),
                             calls=(ob.MethodCall(slot=0),))
        return bytes(img), cls

    def test_replay_records_method_sites_and_only_fill_independent_values(self) -> None:
        data, cls = self._synthetic()
        sites, stats = ob.replay_sites(data, BASE, (cls,))
        self.assertEqual(stats.incomplete_calls, [])
        self.assertEqual(stats.replayed_calls, 2)  # one call per read fill
        got = {(s.function_va, s.site_va, s.address, s.kind, s.width, s.value) for s in sites}
        m = BASE + 0x10
        self.assertEqual(got, {
            (m, m + 0x04, 0xFC0A7010, "write", 4, 1),     # constant: same under both fills
            (m, m + 0x06, 0xFC0A7014, "read", 4, None),
            (m, m + 0x08, 0xFC0A7018, "read", 4, None),
            (m, m + 0x0C, 0xFC0A7018, "write", 4, None),  # read+1: differs per fill -> no value
        })

    def test_fixture_argument_values_are_not_kept(self) -> None:
        data, cls = self._synthetic()
        img = bytearray(data)
        # method @0x20: ldr r0,[r0,#4] ; str r1,[r0,#0x20] ; bx lr
        struct.pack_into("<3H", img, 0x20, 0x6840, 0x6201, 0x4770)
        m = BASE + 0x20
        for fixture, value in ((False, 0x55), (True, None)):
            c = ob.ObjectClass(name="synthetic", ctor=BASE, vtable=BASE + 0x40, instances=((0,),),
                               calls=(ob.MethodCall(va=m, args=(0x55,), fixture_values=fixture),))
            sites, stats = ob.replay_sites(bytes(img), BASE, (c,))
            self.assertEqual(stats.incomplete_calls, [])
            self.assertEqual([(s.address, s.kind, s.value) for s in sites], [(0xFC0A7020, "write", value)])

    def test_instances_keep_their_own_values_at_a_shared_site(self) -> None:
        img = _image()
        # ctor @0x00: str r1,[r0,#0x0c] ; bx lr     (id in r1)
        struct.pack_into("<2H", img, 0x00, 0x60C1, 0x4770)
        # method @0x10: ldr r1,[r0,#0x0c] ; ldr r2,[pc,#4] ; str r1,[r2] ; bx lr ; .word 0xFC0A0000
        struct.pack_into("<4H", img, 0x10, 0x68C1, 0x4A01, 0x6011, 0x4770)
        _put(img, 0x18, 0xFC0A0000)
        _put(img, 0x40, BASE + 0x10 | 1)
        cls = ob.ObjectClass(name="synthetic", ctor=BASE, vtable=BASE + 0x40, instances=((1,), (2,)),
                             calls=(ob.MethodCall(slot=0),))
        sites, stats = ob.replay_sites(bytes(img), BASE, (cls,))
        self.assertEqual(stats.incomplete_calls, [])
        self.assertEqual([(s.site_va, s.address, s.value) for s in sites],
                         [(BASE + 0x14, 0xFC0A0000, 1), (BASE + 0x14, 0xFC0A0000, 2)])


class TestA6400ObjectBaseCounts(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not AVCAM.is_file():
            raise unittest.SkipTest("local av-cam.bin not present")
        data = AVCAM.read_bytes()
        if hashlib.sha256(data).hexdigest() != AVCAM_SHA256:
            raise AssertionError("unexpected av-cam.bin SHA-256")
        cls.replay, cls.scripts, cls.stats = ob.object_base_sites(data)

    def test_e8100_counts(self) -> None:
        regs = {s.address for s in self.replay + self.scripts}
        by_domain: dict[str, int] = {}
        for a in regs:
            d = domains.domain_for_address(a)
            by_domain[d] = by_domain.get(d, 0) + 1
        # O1B: 144 LnkSgc/imgSgc script registers (E8101) + 35 RcvSgc and 12 ZpdPre_PreSgc (E8108).
        self.assertEqual(by_domain, {"O1B": 191, "O2B": 80, "O1A": 4})
        for a in (0xFC0A0000, 0xFC0A0004, 0xFC0A0200, 0xFC0A0204):
            self.assertIn(a, regs)
        self.assertEqual(len({s.function_va for s in self.replay + self.scripts}), 23)
        self.assertEqual(len(self.stats.headers), 13)
        self.assertEqual(self.stats.lookup_failed_ids, [])
        self.assertEqual(self.stats.script_slots, {"+0x00": 12, "+0x04": 1, "+0x08": 12, "+0x0c": 1, "+0x18": 6,
                                                   "+0x24": 13, "+0x38": 12, "+0x54": 3})
        self.assertEqual((self.stats.scripts, len(self.scripts)), (60, 1992))
        self.assertEqual(self.stats.script_leads, {"0xfc0a1000": 18})

    def test_only_the_unbounded_stop_polls_are_incomplete(self) -> None:
        # OutSgc stop (E8100) and TrsSgc stop [1] (E8102) wait on a busy bit without a bound.
        self.assertEqual(self.stats.incomplete_calls, [
            "Camera::DFECore::Ofmt_OutSgc 0x63cd79d4 (0,) fill=0xffffffff",
            "Camera::DFECore::Ofmt_OutSgc 0x63cd79d4 (1,) fill=0xffffffff",
            "Camera::DFECore::TrsSgc 0x63cdaa10 (0,) fill=0xffffffff",
            "Camera::DFECore::TrsSgc 0x63cdaa10 (1,) fill=0xffffffff",
            "Camera::DFECore::TrsSgc 0x63cdaa10 (2,) fill=0xffffffff",
        ])
        self.assertEqual(set(self.stats.stub_hits), {"0x6393ff0c", "0x635dcfa4", "0x635dcfc0", "0x637856c8"})

    def test_mwrap_start_writes_carry_constant_values(self) -> None:
        writes = {(s.address, s.value) for s in self.replay if s.kind == "write" and s.value is not None}
        self.assertIn((0xFC0A0200, 0x10), writes)
        self.assertIn((0xFC0A0200, 0x20), writes)
        self.assertIn((0xFC0A7000, 1), writes)
        self.assertIn((0xFC0A7400, 1), writes)

    def test_trssgc_register_windows(self) -> None:
        trs = [s for s in self.replay if domains.window_of(s.address) is not None]
        offsets = {s.address - domains.window_of(s.address).start for s in trs}
        self.assertEqual(offsets, {0x00, 0x08, 0x10, 0x14, 0x18, 0x1C, 0x20, 0x24, 0x28, 0x2C})
        self.assertEqual({domains.window_of(s.address).start for s in trs},
                         {0xFC0A1500, 0xFC0A2500, 0xFC0AB500})
        self.assertFalse([s for s in self.replay if domains.page_of(s.address) == 0xFC00A000])
        writes = {(s.function_va, s.address, s.value) for s in self.replay if s.kind == "write"}
        # Start [0]: DfeTop set bit per id, then +0x00 = 1; stop [1]: +0x2c = 0, +0x00 = 0.
        for bit in (0x0A, 0x0B, 0x17):
            self.assertIn((0x63CDA932, 0xFC0A0000, 1 << bit), writes)
        for regs in (0xFC0A1500, 0xFC0A2500, 0xFC0AB500):
            self.assertIn((0x63CDA932, regs, 1), writes)
            self.assertIn((0x63CDAA10, regs, 0), writes)
            self.assertIn((0x63CDAA10, regs + 0x2C, 0), writes)
            # Values from fixture arguments (size setters, slot [4] source id) are not kept.
            self.assertIn((0x63CDAAE6, regs + 0x24, None), writes)
            self.assertIn((0x63CDA9E6, regs + 0x2C, None), writes)


if __name__ == "__main__":
    unittest.main()
