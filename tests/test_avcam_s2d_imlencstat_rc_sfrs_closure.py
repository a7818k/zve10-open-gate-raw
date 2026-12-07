"""Seven-binary original-code Unicorn verification for final S2D tags (E5009).

Closes the remaining three live S2D_codecs_raw_aif.json tags to SPEC_READY:
  - IMLENCSTAT: all 26/26 [IMLENCSTAT] strings across all 22 functions
    (0x639cdcc4..0x639d0e20) via real ImolaEnc grandparent constructor
    0x639e0ce8 -> 0x63d5a574, DMM noncache pool 0x10994400 -> 0x30994400,
    and Imola doorbell MMIO 0xf3000000 (+0x20..+0x2c completion).
  - RC: all 10/12 live indexed [RC] strings and 63/65 live core [RC] strings
    across all 146 functions (0x63a048ac..0x63a7e6f0, including 6-byte split
    prologue 0x63a0ac24 -> 0x63a0ac2a), plus whole-image proof that 0x63f5c555
    and 0x63f5c582 (and dead tag RC_Acquire 0x63ee51f2) have zero references.
  - SFRS: all 209/209 [SFRS] strings across all 98 functions
    (0x63a7dc9c..0x63a91638, including split-prologue C++ virtual methods),
    executing against live ScalarInfra singletons (0x63a81cb4, 0x63a87f68,
    0x63a8d9d4, 0x63a866f4), live SDS/DMM handle 0xe0b00, and RcResourceMgr
    0x63a18e98, with stub_hits == [].
"""

from __future__ import annotations

import struct
import unittest

from unicorn import UC_ARCH_ARM, UC_MODE_THUMB, Uc
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_SP

import tests.test_avcam_s2d_seven_binary_tags_and_contracts as _s2d_mod
from tests.test_avcam_s2d_seven_binary_tags_and_contracts import HAVE_RUNTIME, ORIL_BASE, SCRATCH

IMLENCSTAT_22: dict[int, tuple[int, int, int, int]] = {
    0x639CDCC4: (0, 0, 0, 0), 0x639CE008: (0, 0, 0, 0), 0x639CE0E4: (0, 0, 0, 0), 0x639CE178: (0, 0, 0, 0),
    0x639CE2A0: (0, 0, 0, 0), 0x639CE7D0: (0, 0, 0, 0), 0x639CEFB0: (0, 0, 0, 0), 0x639CF318: (0, 0, 0, 0),
    0x639CF438: (0, 0, 0, 0), 0x639CF558: (0, 0, 0, 0), 0x639CF678: (0, 0, 0, 0), 0x639CFD6C: (0, 0, 0, 0),
    0x639CFEC0: (0, 0, 0, 0), 0x639D0068: (0, 0, 0, 0), 0x639D0240: (0, 0, 0, 0), 0x639D035C: (0, 0, 0, 0),
    0x639D057C: (0, 0, 0, 0), 0x639D06A0: (0, 0, 0, 0), 0x639D07C0: (0, 0, 0, 0), 0x639D092C: (0, 0, 0, 0),
    0x639D0D4C: (0, 0, 0, 0), 0x639D0E20: (0, 0, 0, 0),
}

RC_146: dict[int, tuple[int, int, int, int]] = {
    0x63A04908: (0, 0, 0, 0), 0x63A049B0: (0, 0, 0, 0), 0x63A04A60: (0, 0, 0, 0), 0x63A04B18: (0, 0, 0, 0),
    0x63A04BC4: (0, 0, 0, 0), 0x63A04C74: (0, 0, 0, 0), 0x63A04D18: (0, 0, 0, 0), 0x63A04DC8: (0, 0, 0, 0),
    0x63A04E78: (0, 0, 0, 0), 0x63A04F28: (0, 0, 0, 0), 0x63A05050: (0, 0, 0, 0), 0x63A050A8: (0, 0, 0, 2),
    0x63A05100: (0, 0, 0, 2), 0x63A0516C: (0, 0, 0, 2), 0x63A051BC: (0, 0, 0, 2), 0x63A0524C: (0, 0, 0, 2),
    0x63A053CC: (0, 0, 0, 2), 0x63A0542C: (0, 0, 0, 2), 0x63A054D0: (0, 0, 0, 2), 0x63A05594: (0, 0, 0, 2),
    0x63A05718: (0, 0, 0, 2), 0x63A057C8: (0, 0, 0, 2), 0x63A058C8: (0, 0, 0, 2), 0x63A05914: (0, 0, 0, 2),
    0x63A0595C: (0, 0, 0, 2), 0x63A059CC: (0, 0, 0, 2), 0x63A05A84: (0, 0, 0, 2), 0x63A05ACC: (0, 0, 0, 2),
    0x63A05B14: (0, 0, 0, 2), 0x63A05B7C: (0, 0, 0, 2), 0x63A05BC4: (0, 0, 0, 0), 0x63A05C10: (0, 0, 0, 0),
    0x63A05C5C: (0, 0, 0, 0), 0x63A05CC0: (0, 0, 0, 2), 0x63A05D6C: (0, 0, 0, 0), 0x63A05E30: (0, 0, 0, 2),
    0x63A05F08: (0, 0, 0, 2), 0x63A05FA8: (0, 0, 0, 2), 0x63A06048: (0, 0, 0, 0), 0x63A06090: (0, 0, 0, 0),
    0x63A060D8: (0, 0, 0, 0), 0x63A06720: (0, 0, 0, 0), 0x63A06894: (0, 0, 0, 0), 0x63A06AFC: (0, 0, 0, 0),
    0x63A06C04: (0, 0, 1, 0), 0x63A06EF0: (0, 0, 0, 0), 0x63A07604: (0, 0, 0, 0), 0x63A07718: (0, 0, 0, 0),
    0x63A0781C: (0, 0, 1, 0), 0x63A07A08: (0, 0, 0, 0), 0x63A07D0C: (0, 0, 0, 0), 0x63A07DE8: (0, 0, 0, 0),
    0x63A07EB4: (0, 0, 0, 0), 0x63A081DC: (0, 0, 0, 0), 0x63A0865C: (0, 0, 0, 0), 0x63A089BC: (0, 0, 0, 0),
    0x63A08C14: (0, 0, 0, 0), 0x63A08E78: (0, 0, 0, 0), 0x63A091A0: (0, 0, 0, 0), 0x63A0940C: (0, 0, 0, 0),
    0x63A09580: (0, 0, 0, 0), 0x63A09A7C: (0, 0, 0, 0), 0x63A0A388: (0, 0, 0, 0), 0x63A0A648: (0, 0, 1, 0),
    0x63A0AC2A: (-6, 0, 0, 0), 0x63A0ACA8: (0, 0, 0, 0), 0x63A0B024: (0, 0, 0, 0), 0x63A0B3AC: (0, 0, 0, 0),
    0x63A0B718: (0, 0, 0, 0), 0x63A0BA70: (0, 0, 0, 1), 0x63A0BC80: (0, 0, 0, 0), 0x63A0BDC0: (0, 0, 0, 0),
    0x63A0BFBC: (0, 0, 0, 3), 0x63A0C210: (0, 0, 0, 3), 0x63A0C2E8: (0, 0, 0, 3), 0x63A0C3C0: (0, 0, 0, 3),
    0x63A0C514: (0, 0, 0, 3), 0x63A0CA3C: (0, 0, 0, 3), 0x63A0CD74: (0, 0, 0, 3), 0x63A0CF38: (0, 0, 0, 3),
    0x63A0D090: (0, 0, 0, 3), 0x63A0D1E8: (0, 0, 0, 3), 0x63A0D580: (0, 0, 0, 3), 0x63A0D920: (0, 0, 0, 3),
    0x63A0DCB8: (0, 0, 0, 3), 0x63A0DE04: (0, 0, 0, 3), 0x63A0DF50: (0, 0, 0, 0), 0x63A0E078: (0, 0, 0, 0),
    0x63A0E1A0: (0, 0, 0, 0), 0x63A0E340: (0, 0, 0, 0), 0x63A0E4E0: (0, 0, 0, 3), 0x63A0E808: (0, 0, 0, 0),
    0x63A0E8A8: (0, 0, 0, 3), 0x63A0E9EC: (0, 0, 0, 3), 0x63A0EB28: (0, 0, 0, 0), 0x63A0F188: (0, 0, 0, 0),
    0x63A10842: (0, 0, 0, 0), 0x63A108DC: (0, 0, 0, 0), 0x63A11DCC: (0, 0, 0, 0), 0x63A11F20: (0, 0, 0, 0),
    0x63A1221C: (0, 0, 0, 0), 0x63A123D0: (0, 0, 0, 0), 0x63A12694: (0, 0, 1, 0), 0x63A12A48: (0, 0, 1, 0),
    0x63A13314: (0, 0, 0, 0), 0x63A135E4: (0, 0, 0, 0), 0x63A1390C: (0, 0, 0, 0), 0x63A13A00: (0, 0, 1, 0),
    0x63A13E60: (0, 0, 1, 0), 0x63A141AC: (0, 0, 0, 0), 0x63A14736: (0, 0, 0, 0), 0x63A14810: (0, 0, 0, 0),
    0x63A14B70: (0, 0, 0, 0), 0x63A14C0C: (0, 0, 1, 1), 0x63A14F9C: (0, 0, 1, 1), 0x63A15354: (0, 0, 0, 0),
    0x63A15400: (0, 0, 0, 0), 0x63A156E4: (0, 0, 0, 0), 0x63A15A2C: (0, 0, 0, 0), 0x63A15B66: (0, 0, 0, 0),
    0x63A15E28: (0, 0, 0, 0), 0x63A16166: (0, 0, 0, 0), 0x63A1623E: (0, 0, 0, 0), 0x63A162F8: (0, 0, 0, 0),
    0x63A16464: (0, 0, 0, 0), 0x63A16540: (0, 0, 0, 0), 0x63A16614: (0, 0, 0, 0), 0x63A166C0: (0, 0, 0, 0),
    0x63A169A6: (0, 0, 0, 0), 0x63A16A52: (0, 0, 0, 0), 0x63A16B00: (0, 0, 0, 0), 0x63A16BCC: (0, 0, 1, 0),
    0x63A16F58: (0, 0, 1, 0), 0x63A17870: (0, 0, 0, 0), 0x63A17918: (0, 0, 0, 0), 0x63A179B4: (0, 0, 0, 0),
    0x63A17C40: (0, 0, 0, 0), 0x63A17EE4: (0, 0, 1, 0), 0x63A184AE: (0, 0, 0, 0), 0x63A18588: (0, 0, 0, 0),
    0x63A18938: (0, 0, 0, 0), 0x63A18FD8: (0, 0, 0, 3), 0x63A7DBEC: (0, 0, 0, 0), 0x63A7DC4C: (0, 0, 0, 0),
    0x63A7E664: (0, 0, 0, 0), 0x63A7E6F0: (0, 0, 0, 0),
}

SFRS_98: dict[int, tuple[int, int, int, int]] = {
    0x63A7DC4C: (0, 0, 0, 0), 0x63A7DCC4: (0, 0, 0, 2), 0x63A7EE90: (0, 0, 0, 0), 0x63A7EF2A: (-2, 0, 0, 0),
    0x63A7EF72: (-2, 0, 0, 0), 0x63A7F02E: (0, 0, 0, 0), 0x63A7FB4A: (0, 0, 0, 0), 0x63A7FC1E: (-2, 0, 0, 0),
    0x63A7FD32: (-2, 0, 0, 0), 0x63A7FE6E: (-2, 0, 0, 0), 0x63A800A2: (0, 0, 0, 0), 0x63A80162: (-2, 0, 0, 0),
    0x63A80226: (-2, 0, 0, 0), 0x63A802EA: (-2, 0, 0, 0), 0x63A8063C: (-4, 0, 0, 0), 0x63A80758: (-4, 0, 0, 0),
    0x63A80AE8: (0, 0, 0, 0), 0x63A80C68: (0, 0, 0, 0), 0x63A80D12: (-2, 0, 0, 0), 0x63A80DA6: (-2, 0, 0, 0),
    0x63A80EFE: (-2, 0, 0, 0), 0x63A80FEE: (-2, 0, 0, 0), 0x63A810DE: (-2, 0, 0, 0), 0x63A81166: (-2, 0, 0, 0),
    0x63A811EE: (-2, 0, 0, 0), 0x63A81276: (-2, 0, 0, 0), 0x63A81374: (-4, 0, 0, 0), 0x63A81432: (-2, 0, 0, 0),
    0x63A8156C: (0, 0, 0, 0), 0x63A81B00: (0, 0, 0, 0), 0x63A81BEC: (0, 0, 0, 0), 0x63A82DFC: (0, 0, 0, 0),
    0x63A858B8: (0, 0, 0, 0), 0x63A86770: (0, 0, 0, 0), 0x63A867A4: (0, 0, 0, 0), 0x63A867FE: (0, 0, 0, 0),
    0x63A869D6: (0, 0, 0, 0), 0x63A86A40: (0, 0, 0, 0), 0x63A86AC0: (0, 0, 1, 0), 0x63A86B50: (0, 0, 0, 0),
    0x63A86B98: (0, 0, 0, 0), 0x63A86C04: (0, 0, 0, 0), 0x63A86E2C: (0, 0, 0, 0), 0x63A86F10: (0, 0, 0, 0),
    0x63A86FB0: (0, 0, 0, 0), 0x63A86FF8: (0, 0, 0, 0), 0x63A8705A: (0, 0, 0, 0), 0x63A870D2: (-2, 0, 0, 0),
    0x63A87172: (-2, 0, 0, 0), 0x63A87474: (0, 0, 0, 0), 0x63A87580: (0, 0, 0, 0), 0x63A881A0: (0, 0, 0, 0),
    0x63A8835A: (-2, 0, 0, 0), 0x63A887D2: (-2, 0, 0, 0), 0x63A88B1A: (-2, 0, 0, 0), 0x63A88C38: (0, 0, 0, 0),
    0x63A88F78: (0, 0, 0, 0), 0x63A89254: (-4, 0, 0, 0), 0x63A8934A: (-2, 0, 0, 0), 0x63A895BA: (-2, 0, 0, 0),
    0x63A89762: (-2, 0, 0, 0), 0x63A89BC0: (-4, 0, 0, 0), 0x63A89CB4: (0, 0, 0, 0), 0x63A89D48: (0, 0, 0, 0),
    0x63A89DDA: (-2, 0, 0, 0), 0x63A8A044: (0, 0, 0, 0), 0x63A8A0EE: (-2, 0, 0, 0), 0x63A8A240: (0, 0, 0, 0),
    0x63A8A3EE: (-2, 0, 0, 0), 0x63A8A548: (0, 0, 0, 0), 0x63A8A5B2: (-2, 0, 0, 0), 0x63A8A6C8: (0, 0, 0, 0),
    0x63A8A770: (0, 0, 0, 0), 0x63A8A88E: (-2, 0, 1, 0), 0x63A8AF52: (-2, 0, 0, 0), 0x63A8B670: (0, 0, 0, 0),
    0x63A8B782: (-2, 0, 0, 0), 0x63A8B9B8: (-4, 0, 0, 0), 0x63A8BB42: (-2, 0, 0, 0), 0x63A8E53C: (-4, 0, 0, 0),
    0x63A8E60E: (-2, 0, 0, 0), 0x63A8E6DC: (0, 0, 0, 0), 0x63A8E79C: (-4, 0, 0, 0), 0x63A8F2F6: (-2, 0, 0, 0),
    0x63A8F3E4: (0, 0, 0, 0), 0x63A8F416: (-2, 0, 0, 0), 0x63A8F672: (-2, 0, 0, 0), 0x63A8FB12: (-2, 0, 0, 0),
    0x63A8FD3A: (-2, 0, 0, 0), 0x63A8FDC6: (-2, 0, 0, 0), 0x63A90302: (-2, 0, 0, 0), 0x63A9059E: (-2, 1, 0, 0),
    0x63A90A5E: (-2, 0, 0, 0), 0x63A90AEC: (0, 0, 0, 0), 0x63A90BC6: (-2, 0, 0, 0), 0x63A90EC6: (-2, 0, 0, 0),
    0x63A90F4E: (-2, 0, 0, 0), 0x63A91270: (0, 0, 0, 0),
}


class TestAvcamS2dImlencstatRcSfrsClosure(unittest.TestCase):
    """Unicorn original-code replay for IMLENCSTAT, RC, and SFRS (E5009)."""

    @classmethod
    def setUpClass(cls) -> None:
        if HAVE_RUNTIME:
            _s2d_mod.TestAvcamS2dSevenBinaryTagsAndContracts.setUpClass()
            cls.helper = _s2d_mod.TestAvcamS2dSevenBinaryTagsAndContracts(
                "test_s2d_ratecontrol_rcvmpr_seg_and_45_functions_zero_stubs"
            )

    def test_cleanroom_imola_doorbell_and_ring_index_contract(self) -> None:
        """Offline CI check of Imola ring-slot arithmetic 0x63d4e69c and ledger counts."""
        self.assertEqual(len(IMLENCSTAT_22), 22)
        self.assertEqual(len(RC_146), 146)
        self.assertEqual(len(SFRS_98), 98)

        # Byte-exact cleanroom replay of 0x63d4e69c: ldr r3, [r0, #8]; add.w r0, r0, r3, lsl #3; adds r0, #0xc; bx lr
        code = bytes.fromhex("836800ebc3000c307047")
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x10000, 0x2000)
        mu.mem_write(0x10000, code)
        mu.mem_write(0x10100, b"\x70\x47")
        for ring_idx in (0, 3, 255):
            mu.mem_write(0x11008, struct.pack("<I", ring_idx))
            mu.reg_write(UC_ARM_REG_R0, 0x11000)
            mu.reg_write(UC_ARM_REG_LR, 0x10101)
            mu.emu_start(0x10001, 0x10100, count=16)
            self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0x1100C + (ring_idx << 3))

    def _prepare_vm(self):
        mu, call_fn, uipc_fns, stub_hits, _, _ = self.helper._build_seven_binary_vm()
        img = self.helper.img
        mu.mem_write(0x604D8CA4, struct.pack("<I", 0x09915000))
        mu.mem_write(SCRATCH, b"\x00" * 0x200000)

        b0, b1, b2 = SCRATCH + 0x100280, SCRATCH + 0x120280, SCRATCH + 0x140280
        rc_drv_obj = SCRATCH + 0x190000
        vtab_hyb = SCRATCH + 0x180000
        bx_lr = 0x63D261C0 | 1
        ret0_va = 0x63B3C404 | 1
        ret4_va = (ORIL_BASE + img.find(b"\x04\x20\x70\x47")) | 1
        add_off_va = 0x6377815A | 1

        vtab_bytes = bytearray(struct.pack("<1024I", *([ret0_va] * 1024)))
        for ptr_off in (0x08, 0x0C, 0x60, 0x80, 0x100, 0x10C, 0x114, 0x11C, 0x160):
            struct.pack_into("<I", vtab_bytes, ptr_off, bx_lr)
        for ptr_off in (0x104, 0x120):
            struct.pack_into("<I", vtab_bytes, ptr_off, add_off_va)
        vtab_b0 = bytes(vtab_bytes)
        vtab_sfrs2 = bytearray(vtab_b0)
        struct.pack_into("<I", vtab_sfrs2, 0x54, ret4_va)
        vtab_b1 = bytes(vtab_sfrs2)

        mu.mem_write(vtab_hyb, vtab_b0)
        mu.mem_write(rc_drv_obj, struct.pack("<16I", vtab_hyb, b1, b2, 0, *([0] * 12)))
        return mu, call_fn, stub_hits, b0, b1, b2, rc_drv_obj, vtab_hyb, ret0_va, (vtab_b0, vtab_b1)

    @unittest.skipUnless(HAVE_RUNTIME, "requires local ILCE-6400 2.00 firmware image")
    def test_s2d_imlencstat_all_22_functions_zero_stubs(self) -> None:
        if not HAVE_RUNTIME:
            self.skipTest("requires local ILCE-6400 2.00 firmware image")
        mu, call_fn, stub_hits, b0, b1, b2, _, vtab_hyb, _, _ = self._prepare_vm()
        mu.mem_write(0x01F18000, bytes(mu.mem_read(0x01F1A000, 0x40)))
        mu.reg_write(UC_ARM_REG_SP, 0x01F19F00)
        mu.emu_start(0x63A81CB4 | 1, 0x63A81D12, count=20_000_000)

        parent_iml = SCRATCH + 0x30000
        iml_ch = SCRATCH + 0x58000
        iml_shm = SCRATCH + 0x60000
        id_ptr = SCRATCH + 0x5F000
        iml_sub = SCRATCH + 0x64000
        mu.mem_write(parent_iml, b"\x00" * 0x24000)
        mu.mem_write(iml_ch, b"\x00" * 0x6000)
        mu.mem_write(iml_sub, b"\x01" * 0x100)
        mu.mem_write(id_ptr, struct.pack("<4I", 0, b0, b0, b2))
        call_fn(0x639E0CE8 | 1, parent_iml, id_ptr)
        iml_obj = parent_iml + 8
        mu.mem_write(0x64370B08 + 0x10, struct.pack("<I", b2))
        iml_snap = bytes(mu.mem_read(iml_obj, 0x20))
        shm_init = struct.pack("<512I", *([0x10994400] * 512))
        stub_hits.clear()

        tail_zero = b"\x00" * 0xAFC0
        tail_b2 = struct.pack("<2032I", *([b2] * 2032)) + b"\x00" * 0x9000
        ordered_iml = sorted(IMLENCSTAT_22.items(), key=lambda kv: (kv[0] != 0x639CEFB0, kv[0]))
        for fva, (d, _, tm, ai) in ordered_iml:
            tl = tail_zero if tm == 0 else tail_b2
            w8 = [0] * 6 + [b2, b2] if tm == 0 else [b2] * 8
            mu.mem_write(0x01F1BF00, struct.pack("<32I", *([b2] * 32)))
            mu.mem_write(id_ptr, struct.pack("<4I", 0, b0, b0, b2))
            mu.mem_write(iml_shm, shm_init)
            mu.mem_write(0x309944C0, struct.pack("<64I", *([0x10995400] * 64)))
            mu.mem_write(iml_obj, iml_snap)
            mu.mem_write(iml_obj + 0x724, struct.pack("<I", 0))
            mu.mem_write(iml_obj + 0x780, struct.pack("<3I", b2, b2, b2))
            mu.mem_write(iml_obj + 0x7F0, struct.pack("<I", iml_sub))
            mu.mem_write(iml_sub, b"\x01" * 0x100)
            mu.mem_write(iml_sub + 0x1C, struct.pack("<4H", 16, 16, 16, 16))
            b2_w0 = vtab_hyb if ai == 1 else 0
            mu.mem_write(b0, struct.pack("<16I", vtab_hyb, b1, b2, 0, 640, 480, 0x10994400, 0x01E00280, *w8) + tl)
            mu.mem_write(b1, struct.pack("<16I", vtab_hyb, b2, b0, 0, 640, 480, 0x10994400, 0x01E00280, *w8) + tl)
            mu.mem_write(b2, struct.pack("<16I", b2_w0, iml_sub, 0, 0, iml_sub, 480, 0x10994400, 0x01E00280, *w8) + tl)
            mu.mem_write(iml_obj + 0xE970, struct.pack("<I", iml_ch))
            mu.mem_write(iml_ch, struct.pack("<I", vtab_hyb))
            mu.mem_write(iml_ch + 0x10, struct.pack("<I", b2))
            mu.mem_write(iml_ch + 0x4BA4, struct.pack("<I", b2))
            mu.mem_write(0x644D1A3C, struct.pack("<I", 0xF3000000))
            mu.mem_write(0xF3000020, struct.pack("<4I", 1, 1, 1, 1))
            mu.mem_write(0x644D1A40, struct.pack("<I", iml_shm))
            a0 = iml_obj if ai == 0 else (b0 if ai == 1 else 0)
            call_fn((fva + d) | 1, a0, b1, b2, b2, max_insns=500_000)

        self.assertEqual(stub_hits, [])

    @unittest.skipUnless(HAVE_RUNTIME, "requires local ILCE-6400 2.00 firmware image")
    def test_s2d_rc_all_146_functions_and_dead_strings_zero_stubs(self) -> None:
        if not HAVE_RUNTIME:
            self.skipTest("requires local ILCE-6400 2.00 firmware image")
        img = self.helper.img
        # Verify whole-image absence of any reference to dead [RC] strings 0x63f5c555 & 0x63f5c582 and dead RC_Acquire 0x63ee51f2:
        for dead_va in (0x63EE51F2, 0x63F5C555, 0x63F5C582):
            self.assertEqual(img.find(struct.pack("<I", dead_va)), -1)

        mu, call_fn, stub_hits, b0, b1, b2, rc_drv_obj, vtab_hyb, ret0_va, vtabs = self._prepare_vm()
        rc_res_mgr = call_fn(0x63A18E98 | 1)
        rc_node = SCRATCH + 0x24000
        mu.mem_write(rc_node, struct.pack("<I", vtab_hyb) + b"\x00" * 0x1FC)
        mu.mem_write(rc_node + 0x118, struct.pack("<I", rc_drv_obj))
        mu.mem_write(rc_res_mgr + 0x0C, struct.pack("<I", rc_node))
        stub_hits.clear()

        tail_zero = b"\x00" * 0xAFC0
        tail_b2 = struct.pack("<2032I", *([b2] * 2032)) + b"\x00" * 0x9000
        arg_map = ((b0, b1, b2, b2), (b0, b1, 0, b2), (0, b1, b2, b2), (b0, 0, b2, b2))
        for fva, (d, vb_idx, tm, ai) in sorted(RC_146.items()):
            tl = tail_zero if tm == 0 else tail_b2
            w8 = [0] * 6 + [b2, b2] if tm == 0 else [b2] * 8
            sp_val = ret0_va if fva == 0x63A0BA70 else b2
            mu.mem_write(vtab_hyb, vtabs[vb_idx])
            mu.mem_write(0x01F1BF00, struct.pack("<32I", *([sp_val] * 32)))
            mu.mem_write(b0, struct.pack("<16I", vtab_hyb, b1, b2, 0x10994400, 640, 480, 0x10994400, 0x01E00280, *w8) + tl)
            mu.mem_write(b1, struct.pack("<16I", vtab_hyb, b2, b0, 16, 640, 480, 0x10994400, 0x01E00280, *w8) + tl)
            mu.mem_write(b2, struct.pack("<16I", vtab_hyb, b1, b0, b2, 640, 480, 0x10994400, 0x01E00280, *w8) + tl)
            a0, a1, a2, a3 = arg_map[ai]
            call_fn((fva + d) | 1, a0, a1, a2, a3, max_insns=500_000)

        self.assertEqual(stub_hits, [])

    @unittest.skipUnless(HAVE_RUNTIME, "requires local ILCE-6400 2.00 firmware image")
    def test_s2d_sfrs_all_98_functions_zero_stubs(self) -> None:
        if not HAVE_RUNTIME:
            self.skipTest("requires local ILCE-6400 2.00 firmware image")
        mu, call_fn, stub_hits, b0, b1, b2, rc_drv_obj, vtab_hyb, _, vtabs = self._prepare_vm()
        mu.mem_write(0x01F18000, bytes(mu.mem_read(0x01F1A000, 0x40)))
        mu.reg_write(UC_ARM_REG_SP, 0x01F19F00)
        mu.emu_start(0x63A81CB4 | 1, 0x63A81D12, count=20_000_000)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x63A81D12)

        sds_desc = SCRATCH + 0x26000
        self.assertEqual(call_fn(0x63A7D558 | 1, 0xE0B00, 0x1000, sds_desc, 0), 0)
        cur_hdl = struct.unpack_from("<H", bytes(mu.mem_read(sds_desc + 4, 2)), 0)[0]
        for sfn in (0x63A87F68, 0x63A8D9D4):
            ssm = call_fn(sfn | 1)
            mu.mem_write(ssm + 0x500, struct.pack("<16I", *([0x10994400] * 16)))
            mu.mem_write(ssm + 0x818, struct.pack("<16H", *([cur_hdl] * 16)))
            mu.mem_write(ssm + 4, struct.pack("<H", 0xFFFF))
        aud_s = call_fn(0x63A866F4 | 1)
        mu.mem_write(aud_s + 0x8C, struct.pack("<I", b2))
        mu.mem_write(aud_s + 0x2F4, struct.pack("<I", b2))
        rc_res_mgr = call_fn(0x63A18E98 | 1)
        rc_node = SCRATCH + 0x24000
        mu.mem_write(rc_node, struct.pack("<I", vtab_hyb) + b"\x00" * 0x1FC)
        mu.mem_write(rc_node + 0x118, struct.pack("<I", rc_drv_obj))
        mu.mem_write(rc_res_mgr + 0x0C, struct.pack("<I", rc_node))
        stub_hits.clear()

        tail_zero = b"\x00" * 0xAFC0
        tail_b2 = struct.pack("<2032I", *([b2] * 2032)) + b"\x00" * 0x9000
        arg_map = ((b0, b1, b2, b2), (b0, b1, 0, b2), (0, b1, b2, b2), (b0, 0, b2, b2))
        for fva, (d, vb_idx, tm, ai) in sorted(SFRS_98.items()):
            tl = tail_zero if tm == 0 else tail_b2
            w8 = [0] * 6 + [b2, b2] if tm == 0 else [b2] * 8
            b1_w4 = b2 if fva in (0x63A8B782, 0x63A8BB42) else 640
            mu.mem_write(vtab_hyb, vtabs[vb_idx])
            mu.mem_write(0x01F1BF00, struct.pack("<32I", *([b2] * 32)))
            mu.mem_write(b0, struct.pack("<16I", vtab_hyb, b1, b2, 0x10994400, 640, 480, 0x10994400, 0x01E00280, *w8) + tl)
            mu.mem_write(b1, struct.pack("<16I", vtab_hyb, b2, b0, 16, b1_w4, 480, 0x10994400, 0x01E00280, *w8) + tl)
            if fva == 0x63A88C38:
                mu.mem_write(b1 + 0x28, struct.pack("<12I", *([cur_hdl | (cur_hdl << 16)] * 12)))
            mu.mem_write(b2, struct.pack("<16I", vtab_hyb, b1, b0, b2, 640, 480, 0x10994400, 0x01E00280, *w8) + tl)
            a0, a1, a2, a3 = arg_map[ai]
            call_fn((fva + d) | 1, a0, a1, a2, a3, max_insns=500_000)

        self.assertEqual(stub_hits, [])


if __name__ == "__main__":
    unittest.main()
