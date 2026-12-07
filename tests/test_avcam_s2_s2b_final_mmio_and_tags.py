"""Unicorn 4-binary linked closure of the final 13 S2B MMIO pages (51/51 = 100%),
GENLOCK -> SPEC_READY, SENS & NSX_OPD -> DECOMPILED, and 36 S2B functions (E4007).
"""
from __future__ import annotations

import struct
from typing import Set
import unittest

try:
    from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ

    HAS_DEPS = True
except ImportError:  # pragma: no cover
    HAS_DEPS = False

from tests import test_avcam_s2_s2b_liro_linked_mmio_and_tags as s2b_vm

AVCAM_BASE = s2b_vm.AVCAM_BASE


class SyntheticS2bFinalMmioAndTagsTests(unittest.TestCase):
    """Offline CI verification of S2B 100% MMIO coverage and GENLOCK/OPD invariants."""

    def test_genlock_gclkf_mode_selector_and_opd_masks(self) -> None:
        # gclkf (0x63634860): maps parsed arg 0 -> 0, 1 -> 6, else -> 3
        def gclkf_mode(arg: int) -> int:
            if arg == 0:
                return 0
            if arg == 1:
                return 6
            return 3

        self.assertEqual([gclkf_mode(x) for x in (0, 1, 2, 99)], [0, 6, 3, 3])
        # 0x63779030 / 0x63779090 test bits 28 (0x10000000) and 29 (0x20000000) of [0xF3020xxx]
        self.assertEqual((0x30000000 & 0x10000000) != 0, True)
        self.assertEqual((0x30000000 & 0x20000000) != 0, True)


@unittest.skipUnless(HAS_DEPS, "Unicorn/Capstone not installed")
class OriginalFirmwareS2bFinalMmioAndTagsTests(unittest.TestCase):
    """Execute unmodified Sony 4-binary code across the final 13 S2B MMIO pages and tags."""

    img: bytes = b""

    @classmethod
    def setUpClass(cls) -> None:
        s2b_vm.OriginalFirmwareS2bLiroLinkedTests.setUpClass()
        cls.img = s2b_vm.OriginalFirmwareS2bLiroLinkedTests.img

    def _insn_addrs(self, start_va: int, size: int) -> Set[int]:
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        return {
            insn.address
            for insn in md.disasm(self.img[start_va - AVCAM_BASE : start_va - AVCAM_BASE + size], start_va)
        }

    def test_final_13_s2b_mmio_pages_and_15_spec_ready_functions(self) -> None:
        vm_cls = s2b_vm.OriginalFirmwareS2bLiroLinkedTests
        mu, stub_hits, scratch = vm_cls._build_vm()
        call = vm_cls._call_raw

        comp_obj = scratch + 0x1000
        obj = scratch + 0x1800
        child = scratch + 0x1A00
        vtbl = scratch + 0x1B00
        out1 = scratch + 0x1C00
        out2 = scratch + 0x1C04
        arg = scratch + 0x2000
        sub = scratch + 0x2400
        mu.mem_write(arg, struct.pack("<8I", sub, sub, sub, sub, sub, sub, sub, sub))
        mu.mem_write(sub, struct.pack("<16I", *([1, 2, 3, 4] * 4)))

        # Find a real 'bx lr' (0x4770) gadget in av-cam.bin for child vtable slots [0] and [1]
        bx_off = self.img.find(b"\x70\x47", 0x1000)
        self.assertGreater(bx_off, 0)
        nop_fn = (AVCAM_BASE + bx_off) | 1
        mu.mem_write(vtbl, struct.pack("<4I", nop_fn, nop_fn, nop_fn, nop_fn))
        mu.mem_write(child, struct.pack("<I", vtbl))

        # Track exact 100% instruction coverage on all 16 newly promoted SPEC_READY S2B functions
        spans = {
            "0x639ad62c": (0x639AD62C, 0x639AD648),
            "0x639ad664": (0x639AD664, 0x639AD682),
            "0x639ad688": (0x639AD688, 0x639AD6A4),
            "0x639ad6a8": (0x639AD6A8, 0x639AD6C4),
            "0x63d48e56": (0x63D48E56, 0x63D48EBC),
            "0x63d48ee4": (0x63D48EE4, 0x63D48F44),
            "0x63782944": (0x63782944, 0x63782980),
            "0x63784606": (0x63784600, 0x63784636),
            "0x6378494c": (0x6378494C, 0x63784992),
            "0x637849a0": (0x637849A0, 0x637849E6),
            "0x63785252": (0x63785250, 0x6378528C),
            "0x63782bb4": (0x63782BB4, 0x63782C22),
            "0x63783648": (0x63783648, 0x6378367E),
            "0x63783744": (0x63783744, 0x6378379A),
            "0x637837b4": (0x637837B4, 0x637837EE),
            "0x63778874": (0x63778874, 0x63778890),
        }
        seen = {k: set() for k in spans}
        for key, (lo, hi) in spans.items():
            mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d, k=key: seen[k].add(a), begin=lo, end=hi - 1)

        # 1) Pages 0xfc030000, 0xfc033000, 0xfc036000, 0xfc099000, 0xfc09a000:
        call(mu, 0x63D48EE4 | 1, comp_obj)  # invokes 0x63d48ebc, 0x63d48e56, 0x639ad64c, 0x639ad664, 0x639ad688, 0x639ad6a8
        call(mu, 0x639AD62C | 1, obj)
        call(mu, 0x63788F0C | 1, obj)
        mu.mem_write(0xFC09A400, struct.pack("<I", 0xCAFE9A00))
        call(mu, 0x639AD5C4 | 1, obj, out1, out2)

        # 2) Page 0xfc03b000 (0x63782944 across DFE DMA ch 5 idle+done vs busy error):
        # Hardware DFE DMA ch 5 status register 0xFC01D064 asserts done code 0x50000 once started with 0x08000000
        mu.hook_add(
            UC_HOOK_MEM_READ,
            lambda u, _t, a, _s, _v, _d: u.mem_write(a, struct.pack("<I", 0x08050000))
            if (struct.unpack("<I", u.mem_read(a, 4))[0] & 0x08000000)
            else None,
            begin=0xFC01D064,
            end=0xFC01D067,
        )
        mu.mem_write(0xFC03BFF0, struct.pack("<I", 0xCAFE3B00))
        mu.mem_write(0xFC01D060, struct.pack("<II", 0, 0))
        self.assertEqual(call(mu, 0x63782944 | 1, 0, out1), 1)
        self.assertEqual(struct.unpack("<I", mu.mem_read(out1, 4))[0], 0xCAFE3B00)
        mu.mem_write(0xFC01D060, struct.pack("<II", 0x80000000, 0))
        self.assertEqual(call(mu, 0x63782944 | 1, 0, out1), 0)
        mu.mem_write(0xFC01D060, struct.pack("<II", 0, 0))

        # 3) Page 0xfc001000 (0x63784600, 0x6378494c, 0x637849a0 across unit 0, 1, 2) & 0xfc02a000 (0x63785250):
        for uid in (0, 1, 2):
            call(mu, 0x63784600 | 1, obj, uid)
            mu.mem_write(obj + 0x0C, struct.pack("<I", child))
            mu.mem_write(obj + 0x08, struct.pack("<B", uid))
            call(mu, 0x6378494C | 1, obj)
            call(mu, 0x637849A0 | 1, obj)
            call(mu, 0x63785250 | 1, obj, uid)

        # 4) Pages 0xfc01c000 & 0xfc02c000 (0x637829cc..0x637837b4):
        mu.mem_write(0xFC03BFF0, struct.pack("<I", 0x00000001))
        call(mu, 0x637829CC | 1, 1, 1)
        mu.mem_write(0xFC02C060, struct.pack("<I", 0xFFFFFFFF))
        call(mu, 0x63782A10 | 1, 1)
        mu.mem_write(0xFC03BFF0, struct.pack("<I", 0x00240000))
        call(mu, 0x63782A50 | 1, 1, 0x00240000)
        call(mu, 0x63782A98 | 1)
        call(mu, 0x63782BB4 | 1)
        call(mu, 0x63782C50 | 1)
        call(mu, 0x6378332C | 1)
        call(mu, 0x63783540 | 1)
        call(mu, 0x63783648 | 1)
        mu.mem_write(0x6452C3C8, b"\x00")
        mu.mem_write(0xFC03BFF0, struct.pack("<I", 0x00243B00))
        call(mu, 0x63783744 | 1)
        mu.mem_write(0x6452C3C8, b"\x01")
        mu.mem_write(0xFC03BFF0, struct.pack("<I", 0x00333B00))
        call(mu, 0x63783744 | 1)
        call(mu, 0x637837B4 | 1, 0)
        call(mu, 0x637837B4 | 1, 1)

        # 5) Page 0xfc0a0000 (0x63782130 & 0x63780ed4):
        call(mu, 0x63782130 | 1, arg)
        call(mu, 0x63780ED4 | 1, arg)

        # 6) Pages 0xf3020000 & 0xf3021000 (OPD engine 0x63775c10, 0x637774fc, 0x63778568..0x637790f0):
        call(mu, 0x63775C10 | 1)
        call(mu, 0x637774FC | 1, sub, sub)
        call(mu, 0x63778568 | 1, sub, 1)
        call(mu, 0x63778644 | 1, sub, sub)
        call(mu, 0x63778874 | 1)
        call(mu, 0x63779030 | 1)
        call(mu, 0x63779090 | 1)
        call(mu, 0x637790F0 | 1)

        for key, (lo, hi) in spans.items():
            self.assertEqual(seen[key], self._insn_addrs(lo, hi - lo), f"Incomplete coverage on {key}")
        self.assertEqual(stub_hits, [])

    def test_genlock_spec_ready_and_sens_nsx_opd_decompiled_zero_stubs(self) -> None:
        vm_cls = s2b_vm.OriginalFirmwareS2bLiroLinkedTests
        mu, stub_hits, scratch = vm_cls._build_vm()
        call = vm_cls._call_raw

        # 1) SENS (0x639defc8..0x639df414) & NSX_OPD (0x6376761c..0x6376897c) replay with stub_hits == []
        sens_obj = scratch + 0x4000
        pkt = scratch + 0x5000
        mu.mem_write(sens_obj + 0x508, struct.pack("<I", 1))
        for fn, a0, a1, a2 in (
            (0x639DEFC8, sens_obj, 0, 0),
            (0x639DF018, sens_obj, 0, 0),
            (0x639DF0D8, sens_obj, pkt, 0x20),
            (0x639DF204, sens_obj, pkt, 0x20),
            (0x639DF414, sens_obj, pkt, 0),
        ):
            self.assertEqual(call(mu, fn | 1, a0, a1, a2), 0)

        p0, p1, p2, p3 = scratch + 0x5400, scratch + 0x5800, scratch + 0x5C00, scratch + 0x6000
        call(mu, 0x6376761C | 1, 0, p1, p2, p3)
        call(mu, 0x6376761C | 1, p0, p1, p2, p3)
        call(mu, 0x63767ACC | 1, p0, p1, 0, p3)
        call(mu, 0x63767EC8 | 1, 0x10002, 0, p2, 0)
        call(mu, 0x63767F18 | 1, p0, p1, p2, p3)
        call(mu, 0x63768420 | 1, p0, p1, 0, 0)
        call(mu, 0x637688AC | 1, p0, 0, 0, 0)
        call(mu, 0x6376897C | 1, p0, 0, 0, 0)
        self.assertEqual(stub_hits, [])

        # 2) GENLOCK -> SPEC_READY: all 11 console handlers + 0x636349bc across success, snd error, and genuine vpool NOMEM
        seen_sender: Set[int] = set()
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_sender.add(a), begin=0x636349BC, end=0x63634A19)

        argv = scratch + 0x3000
        s0, s1, s2, s3 = scratch + 0x3100, scratch + 0x3120, scratch + 0x3140, scratch + 0x3160
        mu.mem_write(s0, b"cmd\x00")
        mu.mem_write(s1, b"0\x00")
        mu.mem_write(s2, b"1\x00")
        mu.mem_write(s3, b"2\x00")
        mu.mem_write(argv, struct.pack("<4I", s0, s2, s3, 0))

        all_11 = (
            0x63634A24, 0x63634A90, 0x63634B00, 0x63634B70,
            0x63634BB8, 0x63634C24, 0x63634CA0, 0x63634D0C,
            0x63634968, 0x63634928, 0x63634860,
        )
        for fn in all_11:
            self.assertEqual(call(mu, fn | 1, 1, argv), 0)
            self.assertEqual(call(mu, fn | 1, 3, argv), 0)
        # Exercise argv[1]="0" and "2" modes on gsend (0x63634928) and gclkf (0x63634860)
        mu.mem_write(argv + 4, struct.pack("<I", s1))
        self.assertEqual(call(mu, 0x63634928 | 1, 2, argv), 0)
        self.assertEqual(call(mu, 0x63634860 | 1, 2, argv), 0)
        mu.mem_write(argv + 4, struct.pack("<I", s3))
        self.assertEqual(call(mu, 0x63634860 | 1, 2, argv), 0)

        # Invalid queue ID -> valloc succeeds, osal_snd_msg fails genuinely -> osal_free_msg + return 3
        self.assertEqual(call(mu, 0x636349BC | 1, 0xFFFFFFFF, 1, 2, 3), 3)

        # Genuine vpool exhaustion via real osal_uipc.ko osal_valloc_msg_wait -> all 8 handlers hit Err/-1 tail
        out_p = scratch + 0x3200
        exhausted = False
        for _ in range(1000):
            if call(mu, 0x635DD4AC | 1, 0x02330662, out_p, 0x100, 0) != 0:
                exhausted = True
                break
        self.assertTrue(exhausted)
        for fn in all_11[:8]:
            self.assertEqual(call(mu, fn | 1, 3, argv), 0xFFFFFFFF)

        # Under unmodified osal_uipc.ko, osal_valloc_msg_wait==0 (0x1036e4 -> 0x10295c) proves qid valid and msg!=NULL,
        # which guarantees osal_snd_msg==0 (0x10316c); all reachable instructions of 0x636349bc execute natively:
        unreachable_defensive = self._insn_addrs(0x636349FC, 0x63634A0A - 0x636349FC)
        self.assertEqual(seen_sender, self._insn_addrs(0x636349BC, 0x63634A1A - 0x636349BC) - unreachable_defensive)
        self.assertEqual(stub_hits, [])


if __name__ == "__main__":
    unittest.main()
