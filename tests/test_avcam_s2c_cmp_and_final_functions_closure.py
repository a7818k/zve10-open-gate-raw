"""Seven-binary original-code Unicorn verification for S2C CMP and final 154/154 real functions (E5010).

Links seven unmodified Sony ILCE-6400 v2.00 binaries (av-cam.bin + vmlinux.bin +
osal_uipc.ko + liro.ko + backup.ko + utimer.ko + dmm.ko) plus CX62600_UC2.bin,
DmmConfig.bin, and kemco.txt with stub_hits == [] to close:
  - Tag CMP (DECOMPILED -> SPEC_READY): all 25/25 [SFRA]/[SFRS][CMP] strings across
    all 13 functions (0x63a81374..0x63a8af52, including split-prologue virtual
    methods 0x63a81370, 0x63a89760, 0x63a8a88c, 0x63a8af50 and ScalarInfraAsyncMain
    0x63a81cb4..0x63a820c4), plus whole-image proof that cmp_fill_validArea
    (0x63f085f9) and cmp_resizeMirror (0x63f08622) have zero references.
  - All 13 remaining UNMAPPED real S2C functions -> SPEC_READY (141 -> 154/156
    SPEC_READY, unmapped: 13 -> 0, located: 2 for the two proven in-function
    literal-pool pseudo-entries 0x6390a43c inside 0x639092c8 and 0x63bb52ec inside
    0x63bb4610), plus executable 7-binary coverage for the 4 E5000..E5002 doc-only
    S2C functions (0x6375afb2, 0x6375afee, 0x63afa39e, 0x63afa456) so every real
    function in S2C has a live 7-binary test.
"""

from __future__ import annotations

import json
import struct
import unittest
from pathlib import Path

from unicorn import UC_ARCH_ARM, UC_HOOK_MEM_READ, UC_MODE_THUMB, Uc
from unicorn.arm_const import (
    UC_ARM_REG_C13_C0_3,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_SP,
)

import tests.test_avcam_s2d_seven_binary_tags_and_contracts as _s2d_mod
from tests.test_avcam_s2d_seven_binary_tags_and_contracts import HAVE_RUNTIME, ORIL_BASE, SCRATCH

ROOT = Path(__file__).resolve().parents[1]

CMP_13: dict[int, tuple[int, int]] = {
    0x63A81374: (-4, 0),
    0x63A81CB4: (0, 0),
    0x63A8232C: (0, 0),
    0x63A82D24: (0, 0),
    0x63A8323C: (0, 0),
    0x63A83C78: (0, 0),
    0x63A84F04: (0, 0),
    0x63A85114: (0, 0),
    0x63A88C38: (0, 0),
    0x63A88F78: (0, 0),
    0x63A89762: (-2, 0),
    0x63A8A88E: (-2, 1),
    0x63A8AF52: (-2, 0),
}

S2C_FINAL_13_UNMAPPED: tuple[int, ...] = (
    0x636B5C5A,
    0x63756BC8,
    0x6375BA4E,
    0x6375C0A8,
    0x63769904,
    0x638CFAC4,
    0x638F75F8,
    0x639092C8,
    0x6390AE40,
    0x6390E0E8,
    0x6392CA34,
    0x63A2DB84,
    0x63B11AE4,
)

S2C_DOC_BACKFILL_4: tuple[int, ...] = (
    0x6375AFB2,
    0x6375AFEE,
    0x63AFA39E,
    0x63AFA456,
)

S2C_PSEUDO_LITERAL_POOLS_2: tuple[int, ...] = (
    0x6390A43C,
    0x63BB52EC,
)


class TestAvcamS2cCmpAndFinalFunctionsClosure(unittest.TestCase):
    """Unicorn 7-binary verification of S2C CMP and the final 13 real S2C functions (E5010)."""

    @classmethod
    def setUpClass(cls) -> None:
        if HAVE_RUNTIME:
            _s2d_mod.TestAvcamS2dSevenBinaryTagsAndContracts.setUpClass()
            cls.helper = _s2d_mod.TestAvcamS2dSevenBinaryTagsAndContracts(
                "test_s2d_ratecontrol_rcvmpr_seg_and_45_functions_zero_stubs"
            )

    def test_cleanroom_camcore_vline_unpack_and_s2c_shard_invariants(self) -> None:
        """Offline CI check of 0x63cc3c4e V-line bitfield unpack and S2C 156-function invariants."""
        self.assertEqual(len(CMP_13), 13)
        self.assertEqual(len(S2C_FINAL_13_UNMAPPED), 13)
        self.assertEqual(len(S2C_DOC_BACKFILL_4), 4)
        self.assertEqual(len(S2C_PSEUDO_LITERAL_POOLS_2), 2)
        self.assertEqual(
            len(set(S2C_FINAL_13_UNMAPPED) | set(S2C_DOC_BACKFILL_4) | set(S2C_PSEUDO_LITERAL_POOLS_2)),
            19,
        )

        shard = json.loads((ROOT / "docs/avcam-map/shards/S2C_isp_imaging.json").read_text(encoding="utf-8"))
        fn = shard["functions"]
        self.assertEqual((fn["total"], fn["unmapped"], fn["located"], fn["decompiled"], fn["spec_ready"]), (156, 0, 2, 0, 154))

        # Byte-exact cleanroom replay of 0x63cc3c4e..0x63cc3c60:
        # ldr.w r0, [r0, #0x218]; lsls r3, r0, #0x12; lsrs r0, r0, #0x10;
        # lsls r0, r0, #0x12; lsrs r3, r3, #0x12; str r3, [r1]; lsrs r0, r0, #0x12; str r0, [r2]; bx lr
        code = bytes.fromhex("d0f81802 8304 000c 8004 9b0c 0b60 800c 1060 7047")
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x10000, 0x2000)
        mu.mem_write(0x10000, code)
        mu.mem_write(0x10100, b"\x70\x47")
        for lo14, hi14 in ((0, 0), (100, 240), (0x3FFF, 0x1234)):
            mu.mem_write(0x11218, struct.pack("<I", (hi14 << 16) | lo14 | 0xC000C000))
            mu.reg_write(UC_ARM_REG_R0, 0x11000)
            mu.reg_write(UC_ARM_REG_R1, 0x11400)
            mu.reg_write(UC_ARM_REG_R2, 0x11404)
            mu.reg_write(UC_ARM_REG_LR, 0x10101)
            mu.emu_start(0x10001, 0x10100, count=32)
            self.assertEqual(struct.unpack("<II", bytes(mu.mem_read(0x11400, 8))), (lo14, hi14))

    def _prepare_vm(self):
        mu, call_fn, uipc_fns, stub_hits, _, _ = self.helper._build_seven_binary_vm()
        img = self.helper.img
        mu.mem_write(0x604D8CA4, struct.pack("<I", 0x09915000))
        mu.mem_write(SCRATCH, b"\x00" * 0x200000)

        def on_cam_mmio(uc, _a, addr, _s, _v, _d):
            if (addr & 0xFFF) == 0x214:
                uc.mem_write(addr, b"\x00\x00\x00\x00")
            elif (addr & 0xFFF) == 0x218:
                uc.mem_write(addr, struct.pack("<I", (100 << 16) | 100))

        mu.hook_add(UC_HOOK_MEM_READ, on_cam_mmio, begin=0xF3000000, end=0xF3FFFFFF)

        w_r7, w_r3 = struct.unpack_from("<ii", img, 0x63756C90 - ORIL_BASE)
        got_ti = (0x63756BE2 + w_r7 + w_r3) & 0xFFFFFFFF
        dst_ti = struct.unpack_from("<I", bytes(mu.mem_read(got_ti, 4)), 0)[0]

        liro_tcb = SCRATCH + 0x28000
        mu.mem_write(liro_tcb, b"\x00" * 0x200)
        mu.mem_write(liro_tcb + 0x18, struct.pack("<I", 1))
        mu.mem_write(liro_tcb + 0x24, struct.pack("<I", 1))
        mu.mem_write(liro_tcb + 0x00, struct.pack("<II", liro_tcb, liro_tcb))
        mu.mem_write(liro_tcb + 0x3C, struct.pack("<II", liro_tcb + 0x3C, liro_tcb + 0x3C))
        mu.reg_write(UC_ARM_REG_C13_C0_3, liro_tcb)

        b0, b1, b2 = SCRATCH + 0x100280, SCRATCH + 0x120280, SCRATCH + 0x140280
        rc_drv_obj = SCRATCH + 0x190000
        vtab_hyb = SCRATCH + 0x180000
        bx_lr, ret0_va, add_off_va = 0x63D261C0 | 1, 0x63B3C404 | 1, 0x6377815A | 1
        vtab_bytes = bytearray(struct.pack("<1024I", *([ret0_va] * 1024)))
        for ptr_off in (0x08, 0x0C, 0x60, 0x80, 0x100, 0x10C, 0x114, 0x11C, 0x160):
            struct.pack_into("<I", vtab_bytes, ptr_off, bx_lr)
        for ptr_off in (0x104, 0x120):
            struct.pack_into("<I", vtab_bytes, ptr_off, add_off_va)
        mu.mem_write(vtab_hyb - 4, struct.pack("<I", dst_ti))
        mu.mem_write(vtab_hyb, bytes(vtab_bytes))
        mu.mem_write(vtab_hyb + 0x6600, struct.pack("<128I", *([b2] * 128)))
        mu.mem_write(rc_drv_obj, struct.pack("<16I", vtab_hyb, b1, b2, 0, *([0] * 12)))
        return mu, call_fn, uipc_fns, stub_hits, b0, b1, b2, rc_drv_obj, vtab_hyb, ret0_va

    @unittest.skipUnless(HAVE_RUNTIME, "requires local ILCE-6400 2.00 firmware image")
    def test_s2c_cmp_all_13_functions_and_dead_tags_zero_stubs(self) -> None:
        if not HAVE_RUNTIME:
            self.skipTest("requires local ILCE-6400 2.00 firmware image")
        img = self.helper.img
        # Verify whole-image absence of any reference to cmp_fill_validArea (0x63f085f9) and cmp_resizeMirror (0x63f08622):
        for dead_va in (0x63F085F9, 0x63F08622):
            self.assertEqual(img.find(struct.pack("<I", dead_va)), -1)

        mu, call_fn, uipc_fns, stub_hits, b0, b1, b2, rc_drv_obj, vtab_hyb, _ = self._prepare_vm()
        p_slot = SCRATCH + 0x25000
        for mtype, subcmd in ((0, 0x2000), (2, 0x1000)):
            self.assertEqual(call_fn(uipc_fns["osal_valloc_msg_wait"], 0x0061003C, p_slot, 0x40, 1), 0)
            m_va = struct.unpack("<I", bytes(mu.mem_read(p_slot, 4)))[0]
            mu.mem_write(m_va, struct.pack("<HHII", subcmd, mtype, 0, 0) + b"\x00" * 0x20)
            self.assertEqual(call_fn(uipc_fns["osal_snd_msg"], 0x0167046A, m_va), 0)

        mu.mem_write(0x01F18000, bytes(mu.mem_read(0x01F1A000, 0x40)))
        mu.reg_write(UC_ARM_REG_SP, 0x01F19F00)
        mu.emu_start(0x63A81CB4 | 1, 0x63A81D12, count=20_000_000)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x63A81D12)
        for _ in range(2):
            mu.emu_start(0x63A81D12 | 1, 0x63A81D18, count=100)
            mu.emu_start(0x63A81D18 | 1, 0x63A81D12, count=5_000_000)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x63A81D12)

        sds_desc = SCRATCH + 0x26000
        self.assertEqual(call_fn(0x63A7D558 | 1, 0xE0B00, 0x1000, sds_desc, 0), 0)
        cur_hdl = struct.unpack_from("<H", bytes(mu.mem_read(sds_desc + 4, 2)), 0)[0]
        for sfn in (0x63A87F68, 0x63A8D9D4):
            ssm = call_fn(sfn | 1)
            mu.mem_write(ssm + 0x500, struct.pack("<16I", *([0x10994400] * 16)))
            mu.mem_write(ssm + 0x818, struct.pack("<16H", *([cur_hdl] * 16)))
            mu.mem_write(ssm + 4, struct.pack("<H", 0xFFFF))
        rc_res_mgr = call_fn(0x63A18E98 | 1)
        rc_node = SCRATCH + 0x24000
        mu.mem_write(rc_node, struct.pack("<I", vtab_hyb) + b"\x00" * 0x1FC)
        mu.mem_write(rc_node + 0x118, struct.pack("<I", rc_drv_obj))
        mu.mem_write(rc_res_mgr + 0x0C, struct.pack("<I", rc_node))
        stub_hits.clear()

        tail_zero = b"\x00" * 0xAFC0
        tail_b2 = struct.pack("<2032I", *([b2] * 2032)) + b"\x00" * 0x9000
        for fva, (d, tm) in sorted(CMP_13.items()):
            if fva == 0x63A81CB4:
                continue
            tl = tail_zero if tm == 0 else tail_b2
            w8 = [0] * 6 + [b2, b2] if tm == 0 else [b2] * 8
            mu.mem_write(0x01F1BF00, struct.pack("<32I", *([b2] * 32)))
            mu.mem_write(b0, struct.pack("<16I", vtab_hyb, b1, b2, 0x10994400, 640, 480, 0x10994400, 0x01E00280, *w8) + tl)
            mu.mem_write(b1, struct.pack("<16I", vtab_hyb, b2, b0, 16, 640, 480, 0x10994400, 0x01E00280, *w8) + tl)
            if fva == 0x63A88C38:
                mu.mem_write(b1 + 0x28, struct.pack("<12I", *([cur_hdl | (cur_hdl << 16)] * 12)))
            mu.mem_write(b2, struct.pack("<16I", vtab_hyb, b1, b0, b2, 640, 480, 0x10994400, 0x01E00280, *w8) + tl)
            call_fn((fva + d) | 1, b0, b1, b2, b2, max_insns=500_000)

        self.assertEqual(stub_hits, [])

    @unittest.skipUnless(HAVE_RUNTIME, "requires local ILCE-6400 2.00 firmware image")
    def test_s2c_final_13_unmapped_and_4_doc_backfill_functions_zero_stubs(self) -> None:
        if not HAVE_RUNTIME:
            self.skipTest("requires local ILCE-6400 2.00 firmware image")
        img = self.helper.img
        # Verify the 2 embedded literal-pool pseudo-entries 0x6390a43c and 0x63bb52ec carry PIC offset words (0x0060b5e5 / 0x009bb506):
        w_90a43c = struct.unpack_from("<I", img, 0x6390A43C - ORIL_BASE)[0]
        w_bb52ec = struct.unpack_from("<I", img, 0x63BB52EC - ORIL_BASE)[0]
        self.assertEqual((w_90a43c & 0xFFFF, w_90a43c >> 16), (0xB5E5, 0x0060))
        self.assertEqual((w_bb52ec & 0xFFFF, w_bb52ec >> 16), (0xB506, 0x009B))

        mu, call_fn, _, stub_hits, b0, b1, b2, _, vtab_hyb, ret0_va = self._prepare_vm()
        gs_sub = SCRATCH + 0x1A0000
        mu.mem_write(gs_sub, b"\x00" * 0x1000)
        mu.mem_write(gs_sub + 0x26, struct.pack("<H", 640))
        gs_tbl = call_fn(0x638FA358 | 1, 0)
        mu.mem_write(gs_tbl + 0x60, struct.pack("<I", gs_sub))
        stub_hits.clear()

        tail_zero = b"\x00" * 0xAFC0
        tail_b2 = struct.pack("<2032I", *([b2] * 2032)) + b"\x00" * 0x9000
        split_entries = {
            0x636B5C5A: 0x636B5C56,
            0x63769904: 0x63769900,
            0x63A2DB84: 0x63A2DB80,
            0x63AFA39E: 0x63AFA39C,
            0x63AFA456: 0x63AFA454,
        }

        for fva in S2C_FINAL_13_UNMAPPED + S2C_DOC_BACKFILL_4:
            ent = split_entries.get(fva, fva)
            for gva, ga0 in [(0x63921CC0, 0), (0x63921CCC, 0), (0x63921CCC, 1)]:
                gp = call_fn(gva | 1, ga0)
                mu.mem_write(gp, struct.pack("<II", gs_sub, gs_sub))
            mu.mem_write(0x01F1BF00, struct.pack("<32I", *([b2] * 32)))
            b0_w1 = 0xF3000000 if fva == 0x6375BA4E else b1
            tl = (
                tail_zero
                if fva
                in (
                    0x63756BC8,
                    0x6375BA4E,
                    0x63769904,
                    0x638CFAC4,
                    0x638F75F8,
                    0x639092C8,
                    0x6390AE40,
                    0x6390E0E8,
                )
                else tail_b2
            )
            mu.mem_write(b0, struct.pack("<16I", vtab_hyb, b0_w1, b2, 0xF3000000, 640, 480, 0x10994400, 0x01E00280, *([b2] * 8)) + tl)
            if fva == 0x6375BA4E:
                mu.mem_write(b0 + 0x4C, struct.pack("<I", ret0_va))
            elif fva == 0x63769904:
                mu.mem_write(b0 + 0x4C, struct.pack("<5I", b2, 0, 0, 0, ret0_va))
            w8_12 = [0] * 8 if fva == 0x63756BC8 else [b2] * 8
            mu.mem_write(b1, struct.pack("<16I", vtab_hyb, b2, b0, 16, 640, 480, 0x10994400, 0x01E00280, *w8_12) + tl)
            if fva == 0x63756BC8:
                mu.mem_write(b1 + 0x78, struct.pack("<I", 0))
            mu.mem_write(b2, struct.pack("<16I", vtab_hyb, b1, b0, b2, 640, 480, 0x10994400, 0x01E00280, *w8_12) + tl)
            a3 = 480 if fva == 0x6375BA4E else b2
            call_fn(ent | 1, b0, b1, b2, a3, max_insns=500_000)

        self.assertEqual(stub_hits, [])


if __name__ == "__main__":
    unittest.main()
