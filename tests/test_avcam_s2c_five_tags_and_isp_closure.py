"""7-binary linked Unicorn replays closing 5 S2C tags (STAPLE, Staple, CMR, FACE, Astra) and 44 S2C functions to SPEC_READY (E5007).

Links seven unmodified Sony ILCE-6400 v2.00 binaries (av-cam.bin + vmlinux.bin +
osal_uipc.ko + liro.ko + backup.ko + utimer.ko + dmm.ko) plus official setting
images (CX62600_UC2.bin, DmmConfig.bin, kemco.txt) across the ORIL service table
(0x635c60d8, including +0x1bc osal_rcv_msg_tmo, +0x2c0 dmm_direct_call, and all
ten +0x2e0..+0x310 vmlinux.bin adrs_conv routines) with zero unlinked stub hits
(stub_hits == []) and zero synthesized callee returns:

1. Five S2C tags (195 strings) promoted LOCATED -> SPEC_READY:
   - STAPLE (9 strings across 0x637749d0 and 0x63774bbe, including the 6-message
     DDL 0x009306cc MMU handle allocation/query/commit sequence via 0x63d7eadc ->
     0x63a737a0 and DmmConfig.bin unit 0x017b at PA 0x09916000)
   - Staple (49 strings across all 8 functions 0x63774388, 0x637743f8, 0x63774434,
     0x63774470, 0x637749d0, 0x63774a34, 0x63774bbe, 0x63775adc)
   - CMR (22 strings across all 6 functions 0x63846814, 0x638469e6, 0x63846c52,
     0x63846efa, 0x6384706c, 0x6384b4d4)
   - FACE (72 strings across all 25 functions 0x635ed550..0x637670a8 plus 0x637659a4)
   - Astra (43 strings across all 24 functions 0x638d21f0..0x63b1f678 plus 0x63b14158,
     including all 6 tbb selector/error cases 0..5 of 0x638d3fec -> 0x63b371bc ->
     0x63db22f0)

2. Forty-four S2C shard functions promoted to SPEC_READY (3 from DECOMPILED:
   0x63b1dc36, 0x63b1e840, 0x63b1e9c8; 1 from LOCATED: 0x63b087d8; 40 from
   UNMAPPED, including the final 9 Camera::Minna functions 0x6376de40..0x637725cc),
   advancing S2C functions from 97/156 to 141/156 SPEC_READY (unmapped: 13,
   located: 2, decompiled: 0, spec_ready: 141).
"""

from __future__ import annotations

import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.test_avcam_s2c_liro_linked_tags_and_minna_contracts import S2C_MINNA_45  # noqa: E402
from tests import test_avcam_s2d_seven_binary_tags_and_contracts as _s2d_mod  # noqa: E402

HAVE_RUNTIME = _s2d_mod.HAVE_RUNTIME
SCRATCH = _s2d_mod.SCRATCH

S2C_DECOMPILED_3: tuple[int, ...] = (
    0x63B1DC36,
    0x63B1E840,
    0x63B1E9C8,
)

S2C_LOCATED_1: tuple[int, ...] = (
    0x63B087D8,
)

S2C_UNMAPPED_40: tuple[int, ...] = (
    # FACE (6 in S2C shard)
    0x637652DC, 0x63765450, 0x63765558, 0x63766208, 0x637662FC, 0x63766424,
    # Camera::Minna final 9 in S2C shard (AedDrv/DrtDrv/RotateDrvImpl/WorkbufferManager)
    0x6376DE40, 0x6376ED20, 0x6376FBF8, 0x6377172A, 0x63771A7E, 0x63771DD2,
    0x637722FC, 0x63772464, 0x637725CC,
    # Staple / STAPLE (2 in S2C shard)
    0x63774A34, 0x63774BBE,
    # CMR (1 in S2C shard)
    0x6384706C,
    # Astra + IDT (7 UNMAPPED in S2C shard)
    0x63B1093C, 0x63B10A26, 0x63B1DA5A, 0x63B1E5F4, 0x63B1EEE6, 0x63B1F122,
    0x63B371BC,
    # CamPig / IIF / MIF / TRK / GOLFSHOT (15 UNMAPPED in S2C shard)
    0x6375B03E, 0x6375B6D8, 0x6375BBF2, 0x6375BCC8,
    0x63768D20, 0x6376A3E0, 0x63774638,
    0x6378ADB4, 0x637A5C48, 0x63848FF4,
    0x638F7418, 0x6390A924, 0x6390B95C, 0x6390E6B8,
    0x63B41024,
)

S2C_NEW_44: tuple[int, ...] = S2C_DECOMPILED_3 + S2C_LOCATED_1 + S2C_UNMAPPED_40

STAPLE_ALL_8: tuple[int, ...] = (
    0x63774388, 0x637743F8, 0x63774434, 0x63774470,
    0x637749D0, 0x63774A34, 0x63774BBE, 0x63775ADC,
)

CMR_ALL_6: tuple[int, ...] = (
    0x63846814, 0x638469E6, 0x63846C52, 0x63846EFA, 0x6384706C, 0x6384B4D4,
)

FACE_ALL_26: tuple[int, ...] = (
    0x635ED550, 0x635ED644, 0x637650CC, 0x6376525C, 0x637652DC, 0x63765450,
    0x63765558, 0x63765760, 0x63765798, 0x637657DC, 0x63765828, 0x63765874,
    0x637658C0, 0x637658F8, 0x63765934, 0x6376596C, 0x637659A4, 0x63766208,
    0x637662FC, 0x63766424, 0x63766538, 0x63766760, 0x63766924, 0x63766B88,
    0x63766DA8, 0x637670A8,
)

ASTRA_ALL_25: tuple[int, ...] = (
    0x638D21F0, 0x638D23DC, 0x638D3FEC,
    0x63B080F0, 0x63B082D0, 0x63B087D8,
    0x63B1093C, 0x63B10A26, 0x63B11694, 0x63B11E1E, 0x63B14158,
    0x63B1D8A0, 0x63B1DA5A, 0x63B1DC36, 0x63B1DD80, 0x63B1E3AC,
    0x63B1E5F4, 0x63B1E840, 0x63B1E928, 0x63B1E9C8, 0x63B1EAB0,
    0x63B1EB90, 0x63B1EEE6, 0x63B1F122, 0x63B1F678,
)


def _queue_ddl_mmu_sequence(mu, call_fn, uipc_fns, n_handles: int, mmu_hdl: int = 1) -> None:
    """Enqueue the 1 + 2*N + 1 UIPC replies on DDL queue 0x009306cc via real osal_uipc.ko."""
    p_slot = SCRATCH + 0x1EF00

    def push_ddl(payload: bytes) -> None:
        rc_alloc = call_fn(uipc_fns["osal_valloc_msg_wait"], 0x0061003C, p_slot, max(len(payload), 0x18), 1)
        assert rc_alloc == 0, rc_alloc
        m_va = struct.unpack_from("<I", bytes(mu.mem_read(p_slot, 4)), 0)[0]
        mu.mem_write(m_va, payload)
        rc_snd = call_fn(uipc_fns["osal_snd_msg"], 0x009306CC, m_va)
        assert rc_snd == 0, rc_snd

    push_ddl(struct.pack("<HhhHIII", 2, 0, mmu_hdl, 0, 0, 0, 0x02C40000))
    for i in range(n_handles):
        push_ddl(
            struct.pack("<HhhHHHI", 4, 0, mmu_hdl, 0, 1, 0, 0)
            + struct.pack("<II", 0x62C50000 + i * 0x1000, 0x1000)
        )
        push_ddl(struct.pack("<HhhHIII", 6, 0, mmu_hdl, 0, 0, 0, 0))
    push_ddl(struct.pack("<HhhHIII", 6, 0, mmu_hdl, 0, 0, 0, 0))


class TestAvcamS2cFiveTagsAndIspClosure(unittest.TestCase):
    """Proves S2C tags STAPLE, Staple, CMR, FACE, Astra + 44 S2C functions in the 7-binary VM."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._vm_helper = None
        if not HAVE_RUNTIME:
            return
        try:
            _s2d_mod.TestAvcamS2dSevenBinaryTagsAndContracts.setUpClass()
            cls._vm_helper = _s2d_mod.TestAvcamS2dSevenBinaryTagsAndContracts(
                "test_s2d_ratecontrol_rcvmpr_seg_and_45_functions_zero_stubs"
            )
        except unittest.SkipTest:
            cls._vm_helper = None

    def _make_vm(self):
        if not HAVE_RUNTIME or self._vm_helper is None:
            self.skipTest("Official Sony ILCE-6400 v2.00 binaries or Unicorn runtime unavailable")
        return self._vm_helper._build_seven_binary_vm()

    def test_s2c_shard_ledger_invariants(self) -> None:
        self.assertEqual(len(S2C_NEW_44), 44)
        self.assertEqual(len(set(S2C_NEW_44)), 44)
        self.assertEqual(set(S2C_NEW_44) & set(S2C_MINNA_45), set())

        shard_path = ROOT / "docs" / "avcam-map" / "shards" / "S2C_isp_imaging.json"
        shard = json.loads(shard_path.read_text(encoding="utf-8"))
        fn_counts = shard["functions"]
        self.assertEqual(
            fn_counts["unmapped"]
            + fn_counts["located"]
            + fn_counts["decompiled"]
            + fn_counts["spec_ready"],
            fn_counts["total"],
        )
        self.assertEqual(fn_counts["total"], 156)
        self.assertEqual(fn_counts["decompiled"], 0)
        self.assertGreaterEqual(fn_counts["spec_ready"], 141)

        tags = {row["tag"]: row["state"] for row in shard["items"]["tags"]}
        for tag_name in ("STAPLE", "Staple", "CMR", "FACE", "Astra"):
            self.assertEqual(tags[tag_name], "SPEC_READY", tag_name)
        for dead_tag in ("cmp_fill_validArea", "cmp_resizeMirror"):
            self.assertEqual(tags[dead_tag], "UNMAPPED", dead_tag)

    def test_s2c_staple_cmr_face_tags_zero_stubs(self) -> None:
        mu, call_fn, uipc_fns, stub_hits, _uipc_sends, _uipc_reg = self._make_vm()

        b0 = SCRATCH + 0x10000
        b1 = SCRATCH + 0x14000
        b2 = SCRATCH + 0x18000
        vtab = SCRATCH + 0x1C000
        ret0_va = 0x63B3C404 | 1  # original av-cam.bin helper returning r0 = 0
        mu.mem_write(vtab, struct.pack("<64I", *([ret0_va] * 64)))

        # 1. STAPLE (9 strings) + Staple (49 strings) across all 8 functions:
        # Open DmmConfig.bin unit 0x017b (PA 0x09916000, size 0x100 < 0x10000000) via original 0x63940be4
        dmm_slot = SCRATCH + 0x1E000
        mu.mem_write(dmm_slot, b"\x00" * 32)
        rc_open = call_fn(0x63940BE4 | 1, dmm_slot, 0x017B, 1, 0, stack4=5)
        self.assertEqual(rc_open, 0)
        dmm_hdl = struct.unpack_from("<I", bytes(mu.mem_read(dmm_slot, 4)), 0)[0]
        self.assertNotEqual(dmm_hdl, 0)

        for va in STAPLE_ALL_8:
            mu.mem_write(b0, b"\x00" * 0x2000)
            mu.mem_write(b0 + 0x08, struct.pack("<I", b2))
            mu.mem_write(b0 + 0x20, struct.pack("<I", b2))
            mu.mem_write(b1, b"\x00" * 0x2000)
            mu.mem_write(b2, struct.pack("<16I", vtab, b1, 0, 0, *([0] * 12)) + b"\x00" * 0x1FC0)
            if va == 0x63774BBE:
                call_fn(va | 1, b0, b1, b2, b2)
                _queue_ddl_mmu_sequence(mu, call_fn, uipc_fns, n_handles=2, mmu_hdl=3)
                mu.mem_write(b2, struct.pack("<4I", dmm_hdl, dmm_hdl, 0, 0))
                rc_mmu = call_fn(0x63D7EADC | 1, b1, 2, b2, 0)
                self.assertEqual(rc_mmu, b1)
                self.assertEqual(struct.unpack_from("<I", bytes(mu.mem_read(b1 + 8, 4)), 0)[0], 0)
            elif va == 0x63774A34:
                call_fn(va | 1, b0, b1, b2, b2)
                mu.mem_write(b0 + 0x1C, struct.pack("<H", 0xFFFF))
                call_fn(va | 1, b0, b1, b2, b2)
            elif va in (0x637749D0, 0x63775ADC):
                call_fn(va | 1, 0, 0, 0, 0)
            else:
                call_fn(va | 1, b0, b1, b2, b2)
                mu.mem_write(b0, struct.pack("<16H", 16, 16, 20, 20, 16, 16, 20, 20, 1, 1, 16, 16, 16, 16, 16, 16))
                mu.mem_write(b0 + 0x08, struct.pack("<I", b2))
                mu.mem_write(b0 + 0x20, struct.pack("<I", b2))
                mu.mem_write(b1, struct.pack("<16H", 16, 16, 20, 20, 16, 16, 20, 20, 1, 1, 16, 16, 16, 16, 16, 16))
                call_fn(va | 1, b0, b1, b2, b2)

        # 2. CMR (22 strings) across all 6 functions:
        img = self._vm_helper.img
        r5_cmr = (0x6384B4EA + struct.unpack_from("<I", img, 0x6384BB58 - 0x635C6000)[0]) & 0xFFFFFFFF
        got_r7 = (r5_cmr + struct.unpack_from("<I", img, 0x6384BBAC - 0x635C6000)[0]) & 0xFFFFFFFF
        r7_bss = struct.unpack_from("<I", bytes(mu.mem_read(got_r7, 4)), 0)[0]
        mu.mem_write(r7_bss, struct.pack("<I", b2))
        for va in CMR_ALL_6:
            mu.mem_write(b0, b"\x00" * 0x2000)
            mu.mem_write(b1, b"\x00" * 0x2000)
            mu.mem_write(b2, struct.pack("<16I", 1, 2, 0, 0, *([0] * 12)) + b"\x00" * 0x1FC0)
            if va == 0x63846814:
                call_fn(va | 1, 1, 0, 0, 0)
            else:
                call_fn(va | 1, b0, b1, b2, 0)
                call_fn(va | 1, b0, b1, b2, 1)

        # 3. FACE (72 strings) across all 26 functions:
        for va in FACE_ALL_26:
            mu.mem_write(b0, struct.pack("<16I", vtab, b1, b2, 0, 1, 1, 0x14200000, 0x14200000, *([0] * 8)) + b"\x00" * 0x1FC0)
            mu.mem_write(b1, struct.pack("<16I", vtab, b2, b0, 1, 640, 480, 0x14200000, 0, *([0] * 8)) + b"\x00" * 0x1FC0)
            mu.mem_write(b2, b"\x00" * 0x2000)
            if va == 0x637659A4:
                call_fn(va | 1, 0, ret0_va, 0, 0)
            elif va in (0x63765558, 0x6376596C):
                call_fn(va | 1, 0, 0, 0, 0)
            elif va in (0x63766538, 0x63766B88, 0x63766DA8):
                mu.mem_write(b0, b"\x00" * 0x2000)
                mu.mem_write(b0 + 0x64, struct.pack("<I", b2))
                mu.mem_write(b0 + 0xBC, struct.pack("<I", b2))
                call_fn(va | 1, b0, b1, b2, b2)
            else:
                call_fn(va | 1, b0, b1, b2, 0)

        self.assertEqual(stub_hits, [])

    def test_s2c_astra_tag_minna_and_isp_functions_zero_stubs(self) -> None:
        mu, call_fn, _uipc_fns, stub_hits, _uipc_sends, _uipc_reg = self._make_vm()

        b0 = SCRATCH + 0x10000
        b1 = SCRATCH + 0x14000
        b2 = SCRATCH + 0x18000
        vtab = SCRATCH + 0x1C000
        ret0_va = 0x63B3C404 | 1
        mu.mem_write(vtab, struct.pack("<64I", *([ret0_va] * 64)))

        # 1. 15 CamPig / IIF / MIF / TRK / GOLFSHOT S2C functions on clean booted VM:
        isp_15 = (
            0x6375B03E, 0x6375B6D8, 0x6375BBF2, 0x6375BCC8,
            0x63768D20, 0x6376A3E0, 0x63774638,
            0x6378ADB4, 0x637A5C48, 0x63848FF4,
            0x638F7418, 0x6390A924, 0x6390B95C, 0x6390E6B8,
            0x63B41024,
        )
        for va in isp_15:
            mu.mem_write(b0, struct.pack("<16I", vtab, b1, b2, 0, 1, 1, 0x14200000, 0x14200000, *([0] * 8)) + b"\x00" * 0x1FC0)
            mu.mem_write(b1, struct.pack("<16I", vtab, b2, 0, 0, 640, 480, 0x14200000, 0, *([0] * 8)) + b"\x00" * 0x1FC0)
            mu.mem_write(b2, b"\x00" * 0x2000)
            call_fn(va | 1, b0, b1, b2, 0)

        # 2. Final 9 Camera::Minna functions in S2C (AedDrv, DrtDrv, RotateDrvImpl, WorkbufferManager):
        aed_obj = SCRATCH + 0x20000
        drt_obj = SCRATCH + 0x24000
        rot_obj = SCRATCH + 0x28000
        wb_mgr = SCRATCH + 0x2C000
        for obj in (aed_obj, drt_obj, rot_obj, wb_mgr):
            mu.mem_write(obj, b"\x00" * 0x2000)
        call_fn(0x6376A67C | 1, aed_obj)
        call_fn(0x6376CE50 | 1, drt_obj)
        call_fn(0x6376D498 | 1, rot_obj)

        for obj, fn_va in (
            (aed_obj, 0x6376DE40),
            (drt_obj, 0x6376ED20),
            (rot_obj, 0x6376FBF8),
        ):
            mu.mem_write(b1, struct.pack("<16I", 0x14200000, 0x14200000, 640, 480, *([1] * 12)))
            mu.mem_write(b2, b"\x00" * 0x200)
            call_fn(fn_va | 1, obj, b1, b2, 0)

        for obj, fn_va in (
            (aed_obj, 0x6377172A),
            (drt_obj, 0x63771A7E),
            (rot_obj, 0x63771DD2),
        ):
            call_fn(fn_va | 1, obj, 1, b2, 0)

        for obj, st2_fn in (
            (aed_obj, 0x637722FC),
            (rot_obj, 0x63772464),
            (drt_obj, 0x637725CC),
        ):
            mu.mem_write(b1, b"\x00" * 0x200)
            mu.mem_write(obj + 0x8C, struct.pack("<I", 0))
            call_fn(st2_fn | 1, obj, b1, 0, 2)

        # 3. Astra (43 strings across all 25 functions) + 0x63b371bc:
        big_obj = SCRATCH + 0x40000
        sub_big = SCRATCH + 0x52000
        for va in ASTRA_ALL_25:
            if va == 0x638D3FEC:
                continue
            if va == 0x638D21F0:
                mu.mem_write(big_obj, b"\x00" * 0x10000)
                mu.mem_write(big_obj + 0x825, b"\x01")
                mu.mem_write(big_obj + 0x9B4, struct.pack("<I", 4))
                mu.mem_write(big_obj + 0x9A8, struct.pack("<I", 6))
                mu.mem_write(b0, struct.pack("<I", big_obj))
                call_fn(va | 1, b0, 0, 0, 0)
            elif va == 0x63B1EB90:
                call_fn(va | 1, 0, 0, 0, 0)
            elif va in (0x63B1E3AC, 0x63B1E5F4):
                mu.mem_write(b0, struct.pack("<8I", vtab, b1, b2, 0x14200000, 0x14200000, 1, 1, 1) + b"\x00" * 0x1FE0)
                mu.mem_write(b1, struct.pack("<8I", vtab, b2, 0x14200000, 0x14200000, 640, 480, 1, 1) + b"\x00" * 0x1FE0)
                call_fn(va | 1, b0, b1, b2, 0)
            elif va == 0x63B087D8:
                mu.mem_write(b0, struct.pack("<256I", *([b1] * 256)) + b"\x00" * 0x1C00)
                mu.mem_write(b0 + 0x202, b"\x08")
                # Empty std::list sentinel at b0 + 0x478 (begin() == end()):
                mu.mem_write(b0 + 0x478, struct.pack("<4I", b0 + 0x478, b0 + 0x478, 0, 0))
                mu.mem_write(b1, struct.pack("<256I", *([b2] * 256)) + b"\x00" * 0x1C00)
                mu.mem_write(b2, b"\x00" * 0x2000)
                call_fn(va | 1, b0, b1, b2, 0)
            elif va == 0x63B14158:
                mu.mem_write(b0, struct.pack("<256I", *([b1] * 256)) + b"\x00" * 0x1C00)
                mu.mem_write(b1, struct.pack("<256I", *([b2] * 256)) + b"\x00" * 0x1C00)
                mu.mem_write(b2, b"\x00" * 0x2000)
                call_fn(va | 1, b0, b1, b2, 0)
            else:
                mu.mem_write(b0, struct.pack("<16I", vtab, b1, b2, 0, 640, 480, 0x14200000, 0x14200000, *([0] * 8)) + b"\x00" * 0x1FC0)
                mu.mem_write(b1, struct.pack("<16I", vtab, b2, b0, 0, 640, 480, 0x14200000, 0, *([0] * 8)) + b"\x00" * 0x1FC0)
                mu.mem_write(b2, struct.pack("<16I", vtab, b1, b0, 0, 640, 480, 0x14200000, 0, *([0] * 8)) + b"\x00" * 0x1FC0)
                call_fn(va | 1, b0, b1, b2, 0)

        call_fn(0x63DB2386 | 1)
        call_fn(0x63B371BC | 1, b0, 0, b2, 0)

        mu.mem_write(big_obj, b"\x00" * 0x10000)
        mu.mem_write(sub_big, b"\x00" * 0x8000)
        mu.mem_write(big_obj + 0x6C48 + 0x14, struct.pack("<6H", 640, 480, 640, 480, 640, 480))
        mu.mem_write(big_obj + 0x6C48 + 0x28, struct.pack("<I", 0x14200000))
        mu.mem_write(big_obj + 0x6C48 + 0x30, struct.pack("<32H", *([640] * 32)))
        mu.mem_write(sub_big + 0x4AD8, struct.pack("<4H", 640, 480, 640, 480))
        mu.mem_write(sub_big + 0x6280, struct.pack("<36I", *([0x14200000] * 36)))
        mu.mem_write(sub_big + 0x6310, struct.pack("<32H", *([640] * 32)))
        mu.mem_write(big_obj + 0x6680, struct.pack("<I", sub_big))
        mu.mem_write(b0, struct.pack("<I", big_obj))
        for r1_idx in range(6):
            call_fn(0x638D3FEC | 1, b0, r1_idx)

        self.assertEqual(stub_hits, [])


if __name__ == "__main__":
    unittest.main()
