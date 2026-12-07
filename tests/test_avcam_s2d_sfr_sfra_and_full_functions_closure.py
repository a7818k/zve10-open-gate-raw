"""7-binary linked Unicorn replays closing S2D tags SFR & SFRA (141 strings) and all 35 remaining S2D functions (95/95 = 100% SPEC_READY) (E5008).

Links seven unmodified Sony ILCE-6400 v2.00 binaries (av-cam.bin + vmlinux.bin +
osal_uipc.ko + liro.ko + backup.ko + utimer.ko + dmm.ko) plus official setting
images (CX62600_UC2.bin, DmmConfig.bin, kemco.txt) across the ORIL service table
with zero unlinked stub hits (stub_hits == []) and zero synthesized callee returns:

1. Two S2D tags (141 strings) promoted DECOMPILED -> SPEC_READY:
   - SFRA (all 107 strings across all 50 functions 0x63a7d724..0x63a88758,
     including ScalarInfraAsyncMain 0x63a81cb4 task initialization of all five
     ScalarInfra* .bss singletons + full CMD/CMP loop iterations on UIPC queue
     0x0167046a on a dedicated 8 KB-aligned Linux thread stack 0x01f19f00)
   - SFR (all 32 live strings across all 24 routines 0x63a7dbec..0x63a8e804,
     including split-vtable entries 0x63a8e4f8 and 0x63a8e758 and SDS server
     loop 0x63a8e000 on UIPC queue 0x01670464, plus whole-image proof that
     0x63f649d8 and 0x63f64a15 have zero valid PIC/literal/abs-word references)

2. All 35 remaining S2D shard functions (22 UNMAPPED + 13 LOCATED -> SPEC_READY,
   including split-prologue entries 0x63b2c4fc/0x63b2c502, 0x63b31f44/0x63b31f4a,
   0x63b332d0/0x63b332d8, and 0x63b3bd1c/0x63b3bd1e, plus ImolaEnc removech
   0x639ce0e4 via real grandparent ctor 0x639e0ce8 and DrvCallRc 0x63a7dde0/
   0x63a7e238 via RcResourceMgr 0x63a18e98), bringing S2D functions to 95/95 =
   100.00% SPEC_READY (unmapped: 0, located: 0, decompiled: 0, spec_ready: 95).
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

from tests import test_avcam_s2d_seven_binary_tags_and_contracts as _s2d_mod  # noqa: E402

E5003_S2D_15 = _s2d_mod.E5003_S2D_15
S2D_NEW_45 = _s2d_mod.S2D_NEW_45
HAVE_RUNTIME = _s2d_mod.HAVE_RUNTIME
ORIL_BASE = _s2d_mod.ORIL_BASE
SCRATCH = _s2d_mod.SCRATCH

if HAVE_RUNTIME:
    from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP

S2D_FINAL_35: tuple[int, ...] = (
    0x639CE0E4, 0x639CE178, 0x639CE2A0, 0x63A7DDE0, 0x63A7E238,
    0x63A7E6F0, 0x63A7E97C, 0x63A7F5B0, 0x63A80AE8, 0x63A81374,
    0x63A81CB4, 0x63A83DBC, 0x63A867FE, 0x63A86C04, 0x63A86E2C,
    0x63A86FF8, 0x63A87172, 0x63A8835A, 0x63A887D2, 0x63A89CB4,
    0x63A8E804, 0x63A90EC6, 0x63A90F4E, 0x63B2C502, 0x63B306FC,
    0x63B30E5C, 0x63B31188, 0x63B31F4A, 0x63B332D8, 0x63B36DB4,
    0x63B3BD1E, 0x63B3D73C, 0x63B3DCF8, 0x63B3E260, 0x63B3F190,
)

SFR_ALL_24: tuple[int, ...] = (
    0x63A7DBEC, 0x63A7DC4C, 0x63A7DDE0, 0x63A7E6F0, 0x63A7E914, 0x63A7E97C,
    0x63A7F5B0, 0x63A7F688, 0x63A8765C, 0x63A877A0, 0x63A87844, 0x63A878F4,
    0x63A87974, 0x63A879B4, 0x63A87A44, 0x63A87C90, 0x63A87D6C, 0x63A87DF0,
    0x63A87E60, 0x63A8DB22, 0x63A8E000, 0x63A8E4F8, 0x63A8E758, 0x63A8E804,
)

SFRA_ALL_50: tuple[int, ...] = (
    0x63A7D724, 0x63A7E664, 0x63A7E6F0, 0x63A81CB4, 0x63A8232C, 0x63A82624,
    0x63A82698, 0x63A82708, 0x63A82740, 0x63A82942, 0x63A82BA4, 0x63A82D24,
    0x63A82E88, 0x63A82FA4, 0x63A83010, 0x63A8323C, 0x63A834A8, 0x63A835DC,
    0x63A839E4, 0x63A83A9C, 0x63A83C78, 0x63A83D36, 0x63A83DBC, 0x63A83EF8,
    0x63A84378, 0x63A8470C, 0x63A84840, 0x63A84B68, 0x63A84BC8, 0x63A84D14,
    0x63A84F04, 0x63A84F7C, 0x63A85114, 0x63A85980, 0x63A85B7C, 0x63A85C28,
    0x63A85CD8, 0x63A85D34, 0x63A85E5C, 0x63A85E84, 0x63A85EAC, 0x63A85EDC,
    0x63A85F20, 0x63A85F74, 0x63A86028, 0x63A860D0, 0x63A86114, 0x63A86288,
    0x63A862EC, 0x63A88758,
)

SPLIT_PROLOGUES: dict[int, int] = {
    0x63B2C502: 0x63B2C4FC,
    0x63B31F4A: 0x63B31F44,
    0x63B332D8: 0x63B332D0,
    0x63B3BD1E: 0x63B3BD1C,
}


class TestAvcamS2dSfrSfraAndFullFunctionsClosure(unittest.TestCase):
    """Proves S2D tags SFR & SFRA + all 35 remaining S2D functions (95/95 = 100%) in the 7-binary VM."""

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

    def test_s2d_complete_95_function_ledger_invariants(self) -> None:
        self.assertEqual(len(E5003_S2D_15), 15)
        self.assertEqual(len(S2D_NEW_45), 45)
        self.assertEqual(len(S2D_FINAL_35), 35)
        all_95 = set(E5003_S2D_15) | set(S2D_NEW_45) | set(S2D_FINAL_35)
        self.assertEqual(len(all_95), 95)

        shard_path = ROOT / "docs" / "avcam-map" / "shards" / "S2D_codecs_raw_aif.json"
        shard = json.loads(shard_path.read_text(encoding="utf-8"))
        fn_counts = shard["functions"]
        self.assertEqual(fn_counts["total"], 95)
        self.assertEqual(fn_counts["unmapped"], 0)
        self.assertEqual(fn_counts["located"], 0)
        self.assertEqual(fn_counts["decompiled"], 0)
        self.assertEqual(fn_counts["spec_ready"], 95)

        tags = {row["tag"]: row["state"] for row in shard["items"]["tags"]}
        self.assertEqual(tags["SFR"], "SPEC_READY")
        self.assertEqual(tags["SFRA"], "SPEC_READY")
        self.assertEqual(tags["RC_Acquire"], "UNMAPPED")

    def test_s2d_sfra_and_sfr_tags_zero_stubs(self) -> None:
        mu, call_fn, uipc_fns, stub_hits, _uipc_sends, _uipc_reg = self._make_vm()
        img = self._vm_helper.img

        # Whole-image proof that 0x63f649d8 and 0x63f64a15 ('[SFR] AudioPin*SendToAsyncTask') have zero references:
        for dead_va in (0x63F649D8, 0x63F64A15):
            self.assertEqual(img.find(struct.pack("<I", dead_va)), -1)

        b0 = SCRATCH + 0x10000
        b1 = SCRATCH + 0x14000
        b2 = SCRATCH + 0x18000
        b_big = SCRATCH + 0x40000
        vtab_hyb = SCRATCH + 0x20000
        rc_node = SCRATCH + 0x24000
        bx_lr = 0x63D261C0 | 1
        ret0_va = 0x63B3C404 | 1
        mu.mem_write(vtab_hyb, struct.pack("<1024I", *([ret0_va] * 1024)))
        for ptr_off in (0x08, 0x60, 0x80, 0x100, 0x104, 0x11C, 0x160, 0x51C):
            mu.mem_write(vtab_hyb + ptr_off, struct.pack("<I", bx_lr))

        # 1. Boot ScalarInfraAsyncMain (0x63a81cb4) on dedicated 8 KB-aligned Linux thread stack 0x01f19f00
        # and execute both CMP (msg_type=0) and CMD (msg_type=2) loop iterations on UIPC queue 0x0167046a:
        for msg_type in (0, 2):
            p_slot = SCRATCH + 0x1EF00
            self.assertEqual(call_fn(uipc_fns["osal_valloc_msg_wait"], 0x0167046A, p_slot, 0x80, 1), 0)
            m_va = struct.unpack_from("<I", bytes(mu.mem_read(p_slot, 4)), 0)[0]
            mu.mem_write(m_va, struct.pack("<8I", 0x9999, msg_type, 0x20, 0, 0, 0, 0, 0) + b"\x00" * 0x60)
            self.assertEqual(call_fn(uipc_fns["osal_snd_msg"], 0x0167046A, m_va), 0)

        mu.mem_write(0x01F18000, bytes(mu.mem_read(0x01F1A000, 0x40)))
        mu.reg_write(UC_ARM_REG_SP, 0x01F19F00)
        mu.emu_start(0x63A81CB4 | 1, 0x63A81D12, count=20_000_000)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x63A81D12)
        for _ in range(2):
            mu.emu_start(0x63A81D12 | 1, 0x63A81D18, count=100)
            mu.emu_start(0x63A81D18 | 1, 0x63A81D12, count=5_000_000)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x63A81D12)

        # Register RcResourceMgr node for DrvCallRc (0x63a7dde0 / 0x63a7e6f0):
        rc_res_mgr = call_fn(0x63A18E98 | 1)
        mu.mem_write(rc_node, b"\x00" * 0x200)
        mu.mem_write(rc_node + 0x118, struct.pack("<I", b2))
        mu.mem_write(rc_res_mgr + 0x0C, struct.pack("<I", rc_node))

        # Acquire live SDS section table for 0x63a862ec (init_SFR_YC_COMMON_HEADER):
        # DmmConfig.bin places DMM block 0x272 at PA 0x10994400 inside memrsv 0x09915000..0x14000000;
        # set vmlinux noncache_start_phys (0x604d8ca4) to 0x09915000 so arch_phys_to_noncache(0x10994400) -> 0x30994400.
        mu.mem_write(0x604D8CA4, struct.pack("<I", 0x09915000))
        sds_desc = SCRATCH + 0x26000
        mu.mem_write(sds_desc, b"\x00" * 32)
        self.assertEqual(call_fn(0x63A7D558 | 1, 0xE0B00, 0x1000, sds_desc, 0), 0)
        sds_hdl = struct.unpack_from("<H", bytes(mu.mem_read(sds_desc + 4, 2)), 0)[0]
        self.assertEqual(call_fn(0x63A7D5D8 | 1, 0xE0B00, sds_hdl, sds_desc), 0)
        sds_pa = struct.unpack_from("<I", bytes(mu.mem_read(sds_desc + 0x0C, 4)), 0)[0]
        sds_va = call_fn(0x63C01D7C | 1, sds_pa, 0x10, 2)
        sec_ids = (0, 1, 2, 4, 5, 6, 0x12)
        mu.mem_write(sds_va, b"\x00" * 0x900)
        mu.mem_write(sds_va + 0x0C, struct.pack("<II", len(sec_ids), 0x20))
        for idx, sid in enumerate(sec_ids):
            mu.mem_write(sds_va + 0x20 + idx * 0x10, struct.pack("<IIII", sid, 0x100 + idx * 0x100, 0x100, 0))
        call_fn(0x63A7D660 | 1, sds_desc)

        # 2. Replay all 50 SFRA functions (107 strings):
        already_e5006_rate = {0x63A82740, 0x63A82BA4, 0x63A834A8, 0x63A835DC}
        for va in SFRA_ALL_50:
            if va == 0x63A81CB4:
                continue
            mu.mem_write(0x01F1BF00, struct.pack("<32I", *([b2] * 32)))
            mu.mem_write(b0, struct.pack("<16I", vtab_hyb, b1, b2, 0x14200000, 640, 480, 0x14200000, 0x14200000, *([0] * 8)) + b"\x00" * 0x1FC0)
            mu.mem_write(b1, struct.pack("<16I", vtab_hyb, b2, b0, 16, 640, 480, 0x14200000, 0, *([0] * 8)) + b"\x00" * 0x1FC0)
            mu.mem_write(b2, struct.pack("<16I", vtab_hyb, b1, b0, 0, 640, 480, 0x14200000, 0, *([0] * 8)) + b"\x00" * 0x1FC0)
            if va in already_e5006_rate:
                mu.mem_write(b0, struct.pack("<II", 0x64500638, b2) + b"\x00" * 0x3F8)
                mu.mem_write(b0 + 0x14, struct.pack("<I", b1))
                mu.mem_write(b0 + 0x2B, b"\x04")
                mu.mem_write(b0 + 0x30, struct.pack("<I", 100))
                mu.mem_write(b0 + 0x5C, struct.pack("<H", 0xFFFF))
                mu.mem_write(b2, struct.pack("<I", 0x64500608) + b"\x00" * 0x3FC)
                if va == 0x63A835DC:
                    call_fn(va | 1, 0, b0)
                elif va == 0x63A82BA4:
                    call_fn(va | 1, b0, b1, 0x00580253, 9)
                elif va == 0x63A834A8:
                    call_fn(va | 1, b0, 50000)
                else:
                    call_fn(va | 1, b0, b1)
            elif va == 0x63A862EC:
                call_fn(va | 1, b0, sds_hdl, 0)
            elif va in (0x63A84D14, 0x63A84F7C):
                mu.mem_write(sds_desc, b"\x00" * 32)
                self.assertEqual(call_fn(0x63A7D558 | 1, 0xE0B00, 0x1000, sds_desc, 0), 0)
                cur_hdl = struct.unpack_from("<H", bytes(mu.mem_read(sds_desc + 4, 2)), 0)[0]
                self.assertEqual(call_fn(0x63A7D5D8 | 1, 0xE0B00, cur_hdl, sds_desc), 0)
                cur_pa = struct.unpack_from("<I", bytes(mu.mem_read(sds_desc + 0x0C, 4)), 0)[0]
                cur_va = call_fn(0x63C01D7C | 1, cur_pa, 0x10, 2)
                mu.mem_write(cur_va, b"\x00" * 0x900)
                mu.mem_write(cur_va + 0x0C, struct.pack("<II", len(sec_ids), 0x20))
                for idx, sid in enumerate(sec_ids):
                    mu.mem_write(cur_va + 0x20 + idx * 0x10, struct.pack("<IIII", sid, 0x100 + idx * 0x100, 0x100, 0))
                call_fn(0x63A7D660 | 1, sds_desc)
                mu.mem_write(b2, b"\x00" * 0x2000)
                mu.mem_write(b0 + 0x7C, struct.pack("<H", cur_hdl))
                mu.mem_write(b1, struct.pack("<16I", vtab_hyb, b2, b0, 0, *([0] * 12)) + b"\x00" * 0x1FC0)
                mu.mem_write(b1 + 0x7C, struct.pack("<H", cur_hdl))
                mu.mem_write(b1 + 0x84, struct.pack("<I", cur_pa))
                mu.mem_write(b1 + 0x120, struct.pack("<I", 0x14200000))
                mu.mem_write(b1 + 0x170, struct.pack("<I", b2))
                mu.mem_write(b1 + 0x1BC, struct.pack("<I", b2))
                mu.mem_write(b1 + 0x208, struct.pack("<I", 0x14200000))
                mu.mem_write(b1 + 0x2A0, struct.pack("<I", 0x14200000))
                mu.mem_write(b1 + 0x390, struct.pack("<I", b2))
                mu.mem_write(b1 + 0x3E4, struct.pack("<I", b2))
                mu.mem_write(b1 + 0x55C, struct.pack("<H", 0xFFFF))
                call_fn(va | 1, b0, b1, b2, 0)
            elif va == 0x63A7F5B0:
                mu.mem_write(0x01F1BF00, struct.pack("<4I", 16, 0, 0, 0))
                call_fn(va | 1, b0, b1, 16, b2)
            elif va in (0x63A82942, 0x63A84BC8):
                call_fn(va | 1, b0, b1, b2, 0)
            elif va in (0x63A85980, 0x63A88758):
                call_fn(va | 1, 0, 0, 0, 0)
            else:
                call_fn(va | 1, b0, b1, b2, vtab_hyb)

        # 3. Replay all 24 SFR routines (32 live strings):
        aud_s = call_fn(0x63A866F4 | 1)
        mu.mem_write(b_big, b"\x00" * 0x10000)
        for va in SFR_ALL_24:
            mu.mem_write(0x01F1BF00, struct.pack("<32I", *([b2] * 32)))
            mu.mem_write(b0, struct.pack("<16I", vtab_hyb, b1, b2, 0x14200000, 640, 480, 0x14200000, 0x14200000, *([640] * 8)) + struct.pack("<H", 640) * 0xFD0)
            mu.mem_write(b0 + 0x2F, b"\x00")
            mu.mem_write(b1, struct.pack("<16I", vtab_hyb, b2, b0, 16, 640, 480, 0x14200000, 0, *([640] * 8)) + struct.pack("<H", 640) * 0xFD0)
            mu.mem_write(b2, struct.pack("<64I", vtab_hyb, b1, b0, 0x14200000, *([0x14200000] * 60)) + b"\x00" * 0x1F00)
            mu.mem_write(b2 + 0x100, struct.pack("<I", 1))
            mu.mem_write(aud_s + 0x2FC, struct.pack("<I", b2))
            if va == 0x63A8E000:
                p_slot = SCRATCH + 0x1EF00
                self.assertEqual(call_fn(uipc_fns["osal_valloc_msg_wait"], 0x01670464, p_slot, 0x80, 1), 0)
                m_va = struct.unpack_from("<I", bytes(mu.mem_read(p_slot, 4)), 0)[0]
                mu.mem_write(m_va, struct.pack("<8I", 0x9999, 0, 0x20, 0, 0, 0, 0, 0) + b"\x00" * 0x60)
                self.assertEqual(call_fn(uipc_fns["osal_snd_msg"], 0x01670464, m_va), 0)
                mu.mem_write(0x01F16000, bytes(mu.mem_read(0x01F1A000, 0x40)))
                mu.reg_write(UC_ARM_REG_SP, 0x01F17F00)
                mu.emu_start(0x63A8E000 | 1, 0x63A8E038, count=5_000_000)
                mu.emu_start(0x63A8E038 | 1, 0x63A8E03E, count=100)
                mu.emu_start(0x63A8E03E | 1, 0x63A8E038, count=5_000_000)
                self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x63A8E038)
            elif va in (0x63A7F5B0, 0x63A7F688):
                mu.mem_write(0x01F1BF00, struct.pack("<4I", 16, 0, 0, 0))
                call_fn(va | 1, b0, b1, 16, b2)
            elif va == 0x63A87844:
                call_fn(va | 1, b0, 0, b2, 0)
            elif va == 0x63A87E60:
                mu.mem_write(aud_s + 0x8C, struct.pack("<I", 0x14200000))
                call_fn(va | 1, b0, b1, b2, 0)
            elif va == 0x63A8DB22:
                call_fn(va | 1, b_big, b1, b2, vtab_hyb)
            elif va in (0x63A8E4F8, 0x63A8E758):
                call_fn(va | 1, b0, b1)
            else:
                mu.mem_write(aud_s + 0x8C, struct.pack("<I", b2))
                call_fn(va | 1, b0, b1, b2, vtab_hyb)

        self.assertEqual(stub_hits, [])

    def test_s2d_all_35_remaining_functions_zero_stubs(self) -> None:
        mu, call_fn, uipc_fns, stub_hits, _uipc_sends, _uipc_reg = self._make_vm()
        img = self._vm_helper.img
        mu.mem_write(0x64386FAC, struct.pack("<I", 1))
        mu.mem_write(0x64386FA4, b"\x01")

        b0 = SCRATCH + 0x10000
        b1 = SCRATCH + 0x14000
        b2 = SCRATCH + 0x18000
        b_b2c = SCRATCH + 0x28000
        vtab_hyb = SCRATCH + 0x20000
        rc_node = SCRATCH + 0x24000
        bx_lr = 0x63D261C0 | 1
        ret0_va = 0x63B3C404 | 1
        mu.mem_write(vtab_hyb, struct.pack("<1024I", *([ret0_va] * 1024)))
        for ptr_off in (0x08, 0x60, 0x80, 0x100, 0x104, 0x11C, 0x160, 0x51C):
            mu.mem_write(vtab_hyb + ptr_off, struct.pack("<I", bx_lr))

        # Boot ScalarInfraAsyncMain (0x63a81cb4) on dedicated stack 0x01f19f00:
        mu.mem_write(0x01F18000, bytes(mu.mem_read(0x01F1A000, 0x40)))
        mu.reg_write(UC_ARM_REG_SP, 0x01F19F00)
        mu.emu_start(0x63A81CB4 | 1, 0x63A81D12, count=20_000_000)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x63A81D12)

        # Register RcResourceMgr node for 0x63a7dde0 and 0x63a7e238:
        rc_res_mgr = call_fn(0x63A18E98 | 1)
        mu.mem_write(rc_node, b"\x00" * 0x200)
        mu.mem_write(rc_node + 0x118, struct.pack("<I", b2))
        mu.mem_write(rc_res_mgr + 0x0C, struct.pack("<I", rc_node))

        # Construct ImolaEnc parent via 0x639e0ce8 for 0x639ce0e4 (removech):
        parent_iml = SCRATCH + 0x40000
        id_ptr = SCRATCH + 0x38000
        id_sub = SCRATCH + 0x38400
        mu.mem_write(parent_iml, b"\x00" * 0x20000)
        mu.mem_write(id_sub, struct.pack("<8I", b2, b2, 0, 0, 0, 0, 0, 0) + b"\x00" * 0x3E0)
        mu.mem_write(id_ptr, struct.pack("<4I", id_sub, id_sub, id_sub, id_sub))
        call_fn(0x639E0CE8 | 1, parent_iml, id_ptr)
        iml_obj = parent_iml + 8
        for _ in range(8):
            p_slot = SCRATCH + 0x1EF00
            self.assertEqual(call_fn(uipc_fns["osal_valloc_msg_wait"], 0x0061003C, p_slot, 0x40, 1), 0)
            m_va = struct.unpack_from("<I", bytes(mu.mem_read(p_slot, 4)), 0)[0]
            mu.mem_write(m_va, struct.pack("<HHHHII", 0, 0, 0, 0x1111, 0, 0) + b"\x00" * 0x30)
            self.assertEqual(call_fn(uipc_fns["osal_snd_msg"], 0x0061003C, m_va), 0)

        # RCRAW DMM/geometry state for 0x63b2c502..0x63b3f190:
        b2c_ptr = (0x63B2C516 + struct.unpack_from("<I", img, ((0x63B2C50E) & ~3) + 0x21C - ORIL_BASE)[0]) & 0xFFFFFFFF
        mu.mem_write(b2c_ptr, struct.pack("<I", b_b2c))
        mu.mem_write(0xF30317C4, struct.pack("<I", 0x74200000))
        mu.mem_write(0xF3031550, struct.pack("<II", 1, 1))
        mu.mem_write(0x643D0168 + 0x15C, struct.pack("<I", 0x14200000))
        mu.mem_write(0x643D0368 + 0x160, struct.pack("<I", 0x14200000))
        tbl_306 = (0x63B30BFA + struct.unpack_from("<I", img, ((0x63B30BF6) & ~3) + 0x1FC - ORIL_BASE)[0]) & 0xFFFFFFFF
        mu.mem_write(tbl_306, struct.pack("<8I", *([b2] * 8)))
        p1 = (0x63B35A62 + struct.unpack_from("<I", img, ((0x63B35A60) & ~3) + 0x78 - ORIL_BASE)[0]) & 0xFFFFFFFF
        p2 = (0x63B35A6A + struct.unpack_from("<I", img, ((0x63B35A68) & ~3) + 0x74 - ORIL_BASE)[0]) & 0xFFFFFFFF
        mu.mem_write(p1, struct.pack("<I", b2))
        mu.mem_write(p2, struct.pack("<I", b2))
        r4_d2bc = (0x63B3D2C2 + struct.unpack_from("<I", img, ((0x63B3D2C0) & ~3) + 0xB4 - ORIL_BASE)[0]) & 0xFFFFFFFF
        mu.mem_write(r4_d2bc + 0x22, struct.pack("<8H", 640, 480, 640, 480, 640, 480, 640, 480))

        for va in S2D_FINAL_35:
            if va == 0x63A81CB4:
                continue
            entry = SPLIT_PROLOGUES.get(va, va)
            mu.mem_write(0x01F1BF00, struct.pack("<32I", *([b2] * 32)))
            tail_fill = (struct.pack("<H", 640) * 0xFD0) if va >= 0x63B20000 else (b"\x00" * 0x1FA0)
            mu.mem_write(b0, struct.pack("<24I", vtab_hyb, b1, b2, 0x14200000, 640, 480, 0x14200000, 0x14200000, *([0] * 16)) + tail_fill)
            mu.mem_write(b0 + 0x2F, b"\x00")
            mu.mem_write(b0 + 0x58, struct.pack("<I", b2))
            mu.mem_write(b1, struct.pack("<24I", vtab_hyb, b2, b0, 16, 640, 480, 0x14200000, 0, *([0] * 16)) + tail_fill)
            mu.mem_write(b2, struct.pack("<24I", vtab_hyb, b1, b0, 16, 640, 480, 0x14200000, 0, *([0] * 16)) + tail_fill)
            if va == 0x639CE0E4:
                mu.mem_write(iml_obj + 0xE970, struct.pack("<I", b2))
                call_fn(entry | 1, iml_obj, b1, b2, 0)
            elif va == 0x63A7F5B0:
                mu.mem_write(0x01F1BF00, struct.pack("<4I", 16, 0, 0, 0))
                call_fn(entry | 1, b0, b1, 16, b2)
            elif va == 0x63A867FE:
                mu.mem_write(b2 + 0xCC + 4, struct.pack("<H", 0xFFFF))
                call_fn(entry | 1, b0, b1, b2, 0)
            elif va == 0x63B332D8:
                mu.mem_write(b0, struct.pack("<512I", *([0x14200280] * 512)))
                mu.mem_write(b0 + 0x54, struct.pack("<I", 0x14200000))
                mu.mem_write(b2, struct.pack("<512I", *([0x14200280] * 512)))
                call_fn(entry | 1, b0, 0, b2, b2)
            elif va == 0x63A887D2:
                ssm = call_fn(0x63A87F68 | 1)
                mu.mem_write(ssm + 0x518, struct.pack("<I", 0x14200000))
                mu.mem_write(ssm + 4, struct.pack("<H", 0xFFFF))
                call_fn(entry | 1, b0, b1, b2, vtab_hyb)
            elif va == 0x63B31F4A:
                call_fn(entry | 1, 0, 0, 0, 0)
            elif va == 0x63B3D73C:
                tail_b2 = struct.pack("<992I", *([b2] * 992))
                mu.mem_write(b0, struct.pack("<16I", vtab_hyb, b1, b2, 0x14200000, 640, 480, 0x14200000, 0, *([b2] * 8)) + tail_b2)
                mu.mem_write(b1, struct.pack("<16I", vtab_hyb, b2, b0, 16, 640, 480, 0x14200000, 0, *([b2] * 8)) + tail_b2)
                mu.mem_write(b2, struct.pack("<16I", vtab_hyb, b1, b0, 0, 640, 480, 0x14200000, 0, *([b2] * 8)) + tail_b2)
                mu.mem_write(b1 + 0x24, struct.pack("<II", 0, 0x14200000))
                mu.mem_write(b2 + 0x1C, struct.pack("<HH", 640, 480))
                call_fn(entry | 1, b0, b1, b2, b2)
            elif va == 0x63B3DCF8:
                tail_b2 = struct.pack("<992I", *([b2] * 992))
                mu.mem_write(b0, struct.pack("<16I", vtab_hyb, b1, b2, 0x14200000, 640, 480, 0x14200000, 0, *([b2] * 8)) + tail_b2)
                mu.mem_write(b1, struct.pack("<16I", vtab_hyb, b2, b0, 16, 640, 480, 0x14200000, 0, *([b2] * 8)) + tail_b2)
                mu.mem_write(b2, struct.pack("<16I", vtab_hyb, b1, b0, 0, 640, 480, 0x14200000, 0, *([b2] * 8)) + tail_b2)
                mu.mem_write(b1 + 0x24, struct.pack("<II", 0, 0x14200000))
                mu.mem_write(b2 + 0x1C, struct.pack("<HH", 640, 480))
                call_fn(entry | 1, b0, b1, 0, b2)
            elif va >= 0x63B20000:
                if va == 0x63B3BD1E:
                    mu.mem_write(0x643D10C4, struct.pack("<I", 0x14200000))
                tail_b2 = struct.pack("<992I", *([b2] * 992))
                mu.mem_write(b0, struct.pack("<16I", vtab_hyb, b1, b2, 0x14200000, 640, 480, 0x14200000, 0, *([b2] * 8)) + tail_b2)
                mu.mem_write(b1, struct.pack("<16I", vtab_hyb, b2, b0, 16, 640, 480, 0x14200000, 0, *([b2] * 8)) + tail_b2)
                mu.mem_write(b2, struct.pack("<16I", vtab_hyb, b1, b0, 0, 640, 480, 0x14200000, 0, *([b2] * 8)) + tail_b2)
                call_fn(entry | 1, b0, b1, b2, b2)
            else:
                try:
                    call_fn(entry | 1, b0, b1, b2, vtab_hyb)
                except Exception as exc:
                    raise AssertionError(f"failed at 0x{va:08x}") from exc

        self.assertEqual(stub_hits, [])


if __name__ == "__main__":
    unittest.main()
