"""5-binary linked Unicorn closure of 8 Shard-2F tags and 26 Shard-2F functions (E6008).

Extends the 5-binary linked Unicorn VM from ``E6006`` (``av-cam.bin`` +
``vmlinux.bin`` + ``osal_uipc.ko`` + ``liro.ko`` + ``backup.ko`` initialized
against ``CX62600_UC2.bin`` and ``kemco.txt`` ``memrsv=`` regions) with the
Linux ``task_struct->stack`` backpointer (``[tasks + 8] = threads``) and ARM
``TPIDRURO`` TCB pointer (``UC_ARM_REG_C13_C0_3``) to promote:
- 8 Shard-2F tags from ``DECOMPILED`` to ``SPEC_READY`` (``11 -> 19 / 23``):
  ``BL`` (36/36 referencing functions), ``Glee`` (5/5), ``GleeInput`` (8/8),
  ``GleeOutput`` (8/8), ``GleePower`` (10/10), ``RcvINF`` (13/13),
  ``RcvRMC`` (2/2), and ``glee_drv`` (16/16), with exhaustive zero-reference
  verification of orphaned ``.rodata`` literals and ``stub_hits == []``.
- 26 Shard-2F functions from ``DECOMPILED`` to ``SPEC_READY`` (``56 -> 82 / 94``):
  ``0x6365728e`` (``0x6365728c``), ``0x63669620``, ``0x636767b2`` (``0x636767ac``),
  ``0x636b1c30``, ``0x63857404``, ``0x63857be4``, ``0x63857e08``, ``0x63857ea0``,
  ``0x63857fa0``, ``0x63859160``, ``0x6385926c``, ``0x638593a0``, ``0x63859dfa``,
  ``0x63859ef2``, ``0x6385a1e2``, ``0x6385a2ea``, ``0x6385a3fa``, ``0x6385a506``,
  ``0x6385ad36``, ``0x6385adfe``, ``0x6385e054``, ``0x6385e3f8`` (continuation
  body ``0x6385e444..0x638601f2`` of ``0x6385e054``), ``0x63860350``,
  ``0x639bc2b4``, ``0x639bd964``, and ``0x639dc10a`` (``0x639dc108``).
"""
from __future__ import annotations

from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.research import avcam_dashboard as dashboard  # noqa: E402
import tests.test_avcam_s2f_tags_and_functions_replay as _s2f_base  # noqa: E402

HAVE_RUNTIME = _s2f_base.HAVE_RUNTIME

if HAVE_RUNTIME:
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, Uc
    from unicorn.arm_const import (
        UC_ARM_REG_C13_C0_3,
        UC_ARM_REG_LR,
        UC_ARM_REG_PC,
        UC_ARM_REG_R0,
        UC_ARM_REG_R1,
    )


PROMOTED_TAGS_8 = (
    "BL",
    "Glee",
    "GleeInput",
    "GleeOutput",
    "GleePower",
    "RcvINF",
    "RcvRMC",
    "glee_drv",
)


class OfflineS2FVtableAndTagsClosureTests(unittest.TestCase):
    """Offline CI checks for S2F E6008 shard state and synthetic Thumb-2 dispatch."""

    def test_s2f_e6008_shard_counts_and_tag_states(self) -> None:
        map_dir = ROOT / "docs" / "avcam-map"
        shards = dashboard.load_shards(map_dir)
        dashboard.validate(shards, dashboard.load_denominators(map_dir))
        s2f = shards["2F"]
        tags = {t["tag"]: t["state"] for t in s2f["items"]["tags"]}
        for tname in PROMOTED_TAGS_8:
            self.assertEqual(tags[tname], "SPEC_READY", tname)
        self.assertIn(tags["BT"], ("DECOMPILED", "SPEC_READY"))
        for unref in ("LensData0", "LensData1", "LensDrive"):
            self.assertEqual(tags[unref], "UNMAPPED")
        spec_ready_tags = [k for k, v in tags.items() if v == "SPEC_READY"]
        self.assertGreaterEqual(len(spec_ready_tags), 19)
        fn_counts = s2f["functions"]
        self.assertEqual(fn_counts["total"], 94)
        self.assertGreaterEqual(fn_counts["spec_ready"], 82)
        self.assertEqual(fn_counts["spec_ready"] + fn_counts["decompiled"], 94)
        self.assertEqual(fn_counts["located"], 0)
        self.assertEqual(fn_counts["unmapped"], 0)

    @unittest.skipUnless(HAVE_RUNTIME, "Unicorn not installed")
    def test_synthetic_pre_push_tbh_dispatcher_in_unicorn(self) -> None:
        """Clean-room Thumb-2 fixture modeling pre-push header load + TBH dispatch."""
        # ldrh r2, [r1]; cmp r2, #0x55; bne mismatch
        # ldrh r3, [r1, #2]; cmp r3, #1; bhi out_of_range
        # tbh [pc, r3, lsl #1] ; .short 2, 4
        # case0: movs r0, #10; bx lr
        # case1: movs r0, #20; bx lr
        # out_of_range: movs r0, #1; bx lr
        # mismatch: movs r0, #2; bx lr
        code = bytes.fromhex(
            "0a88552a0cd14b88012b07d8"
            "dfe813f002000400"
            "0a207047142070470120704702207047"
        )
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x10000, 0x2000)
        mu.mem_write(0x10000, code)
        for hdr, sub, want in ((0x11, 0, 2), (0x55, 5, 1), (0x55, 0, 10), (0x55, 1, 20)):
            mu.mem_write(0x11000, struct.pack("<HH", hdr, sub))
            mu.reg_write(UC_ARM_REG_R0, 0)
            mu.reg_write(UC_ARM_REG_R1, 0x11000)
            mu.reg_write(UC_ARM_REG_LR, 0x10801)
            mu.emu_start(0x10001, 0x10800, count=25)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x10800)
            self.assertEqual(mu.reg_read(UC_ARM_REG_R0), want)


class LinkedS2FVtableAndTagsClosureReplayTests(unittest.TestCase):
    """5-binary linked Unicorn replays closing 8 S2F tags and 26 S2F functions (E6008)."""

    @classmethod
    def setUpClass(cls) -> None:
        _s2f_base.LinkedS2FTagsAndFunctionsReplayTests.setUpClass()
        cls.vm = _s2f_base.LinkedS2FTagsAndFunctionsReplayTests("test_sio_and_spi_tags_spec_ready_zero_stubs")
        cls.mu = _s2f_base.LinkedS2FTagsAndFunctionsReplayTests.mu
        cls.big_buf = _s2f_base.LinkedS2FTagsAndFunctionsReplayTests.big_buf
        cls.tasks = _s2f_base.LinkedS2FTagsAndFunctionsReplayTests.tasks
        cls.threads = _s2f_base.LinkedS2FTagsAndFunctionsReplayTests.threads

    def _call_clean(self, fn_va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
        return self.vm._call_clean(fn_va, r0, r1, r2, r3)

    def _fresh_vm(self) -> None:
        self.vm._reset_vm()
        self.mu.mem_write(self.tasks + 8, struct.pack("<I", self.threads))
        tcb = 0x710FD000
        self.mu.mem_write(tcb + 0x18, struct.pack("<I", 1))
        self.mu.mem_write(tcb + 0x24, struct.pack("<I", 1))
        self.mu.reg_write(UC_ARM_REG_C13_C0_3, tcb)

    def test_glee_5_tags_all_47_functions_spec_ready_zero_stubs(self) -> None:
        self._fresh_vm()
        big = self.big_buf
        glee, pwr, gin, gout, obs, arg = (
            big + 0x10000,
            big + 0x11000,
            big + 0x12000,
            big + 0x13000,
            big + 0x14000,
            big + 0x15000,
        )
        for p in (glee, pwr, gin, gout, obs, arg):
            self.mu.mem_write(p, bytes(0x400))
        # Seed real relocated .data C++ vtables (0x644e5d68..0x644e5de0)
        self.mu.mem_write(glee, struct.pack("<4I", 0x644E5DB8, pwr, gin, gout))
        self.mu.mem_write(glee + 0x18, struct.pack("<I", obs))
        self.mu.mem_write(pwr, struct.pack("<3I", 0x644E5DE0, gin, gout))
        self.mu.mem_write(gin, struct.pack("<2I", 0x644E5D68, pwr))
        self.mu.mem_write(gout, struct.pack("<2I", 0x644E5DC8, pwr))

        # 1. Glee (5/5 functions: 0x63622100, 0x636223e8, 0x63622488, 0x63622590, 0x636226e0)
        self._call_clean(0x63622590, glee)
        self._call_clean(0x636226E0, glee)
        self._call_clean(0x63622100, glee, 0)  # null cmd guard
        for cmd_id in (0, 1, 5, 0x39, 0x3A):
            self.mu.mem_write(arg, struct.pack("<I", cmd_id) + bytes(0x40))
            self._call_clean(0x63622100, glee, arg)
        for err_v in (0, 0x55):
            self.mu.mem_write(glee + 0x1C, struct.pack("<I", err_v))
            self.assertEqual(self._call_clean(0x636223E8, glee), err_v)
        for init_b in (0, 1):
            self.mu.mem_write(0x6445CF53, bytes([init_b]))
            self._call_clean(0x63622488, glee, 0)

        # 2. GleeInput (8/8 functions: 0x63621384..0x63621e10)
        for fv in (
            0x63621384,
            0x6362148C,
            0x63621554,
            0x63621860,
            0x63621990,
            0x636219DC,
            0x63621C70,
            0x63621E10,
        ):
            self._call_clean(fv, gin, arg)

        # 3. GleeOutput (8/8 functions: 0x63622850..0x63623124 across level <=15 & >15)
        for lvl in (4, 20):
            self.mu.mem_write(arg, struct.pack("<I", lvl))
            self._call_clean(0x63622850, gout, arg)
        for fv in (
            0x636228E8,
            0x63622928,
            0x63622B24,
            0x63622C70,
            0x63622DB8,
            0x63622F7C,
            0x63623124,
        ):
            self._call_clean(fv, gout, arg)

        # 4. GleePower (10/10 functions: 0x63623334..0x63623a08)
        self._call_clean(0x63623334, pwr, 0)
        self.mu.mem_write(pwr + 0x20, b"\x00\x00\x00\x00")
        self._call_clean(0x6362337C, pwr, 0)
        for fv in (
            0x63623414,
            0x63623548,
            0x636235D4,
            0x63623754,
            0x636237AC,
            0x63623910,
            0x63623978,
            0x63623A08,
        ):
            self._call_clean(fv, pwr, arg)

        # 5. glee_drv (16/16 functions: 0x6361ddfc..0x636211b0, including pre-push 0x63620e70)
        self._call_clean(0x6361DDFC, glee)
        for mode_r1 in (0, 1, 2, 3):
            self._call_clean(0x63620E70, 0, mode_r1)
        for fv in (
            0x6361DEDC,
            0x6361E438,
            0x6361E612,
            0x6361EAA8,
            0x6361FC54,
            0x63620164,
            0x63620204,
            0x636202C8,
            0x63620818,
            0x636208D0,
            0x63620B8C,
            0x63620C58,
            0x63620FD6,
            0x636211B0,
        ):
            self._call_clean(fv, glee, arg)

    def test_rcvinf_and_rcvrmc_tags_and_dispatchers_spec_ready_zero_stubs(self) -> None:
        self._fresh_vm()
        big = self.big_buf
        name_obj = big + 0x2A000
        self.mu.mem_write(name_obj, struct.pack("<2I", name_obj, name_obj + 0x20))
        self.mu.mem_write(name_obj + 0x20, b"DEC\x00")

        # 1. RcvINF 0x639dc108 across all 6 category guards, [r4+4]!=[r5+8], >0xf, and all 16 TBH cases (0x301..0x310)
        r4_inf, r5_inf, sub_inf = big + 0x20000, big + 0x20200, big + 0x20400
        self.mu.mem_write(r4_inf, struct.pack("<3I", name_obj, 7, sub_inf) + bytes(0x80))
        for off in range(0, 0x100, 4):
            self.mu.mem_write(sub_inf + off, struct.pack("<I", big + 0x20600))
        for cat in (0x005700F9, 0x005720F9, 0x0057060A, 0x00C2019F, 0x00C20219, 0x12345678):
            self.mu.mem_write(r5_inf, struct.pack("<HHII", 0, 0x301, 0, 7) + bytes(0x80))
            self._call_clean(0x639DC108, r4_inf, r5_inf, 0, cat)
        self.mu.mem_write(r5_inf + 8, struct.pack("<I", 99))
        self._call_clean(0x639DC108, r4_inf, r5_inf, 0, 0x005700F9)
        for sub_cmd in range(0x301, 0x312):
            self.mu.mem_write(r5_inf, struct.pack("<HHII", 0, sub_cmd, 0, 7) + bytes(0x80))
            self._call_clean(0x639DC108, r4_inf, r5_inf, 0, 0x005700F9)

        # 2. RcvRMC 0x636767ac (mismatch + out-of-range + all 15 TBH cases 0x10d..0x11b) & 0x6365728c
        this_rmc, obs_rmc, sm_rmc, msg_rmc, ext_buf = (
            big + 0x25000,
            big + 0x26000,
            big + 0x27000,
            big + 0x29000,
            big + 0x50000,
        )
        for p in (this_rmc, obs_rmc, sm_rmc, msg_rmc, ext_buf):
            self.mu.mem_write(p, bytes(0x900))
        leaf_node, list_sentinel = big + 0x2B000, big + 0x2B400
        self.mu.mem_write(leaf_node, bytes(0x200))
        self.mu.mem_write(list_sentinel, struct.pack("<4I", 0, 0, list_sentinel, list_sentinel))
        rb_hdr = big + 0x52000
        self.mu.mem_write(
            rb_hdr,
            struct.pack("<6I", rb_hdr + 4, 0, 0, rb_hdr + 4, rb_hdr + 4, 0),
        )
        self.mu.mem_write(sm_rmc, struct.pack("<I", name_obj))
        self.mu.mem_write(obs_rmc + 0x88 + 0x847F4, struct.pack("<I", ext_buf))
        self.mu.mem_write(obs_rmc + 0x84848, struct.pack("<I", rb_hdr))
        self.mu.mem_write(obs_rmc, struct.pack("<4I", 0x644E72E8, sm_rmc, sm_rmc, sm_rmc))
        for off in range(0x10, 0x880, 4):
            self.mu.mem_write(obs_rmc + off, struct.pack("<I", sm_rmc))
        for off in range(0, 0x880, 4):
            self.mu.mem_write(this_rmc + off, struct.pack("<I", obs_rmc))
        self.mu.mem_write(this_rmc, struct.pack("<2I", name_obj, obs_rmc))
        self.mu.mem_write(
            this_rmc + 0x18,
            struct.pack("<4I", this_rmc + 0x18, 0, this_rmc + 0x18, this_rmc + 0x18),
        )

        self.mu.mem_write(msg_rmc, struct.pack("<HH", 0x1111, 0x10D) + struct.pack("<32I", *([name_obj] * 32)))
        self._call_clean(0x636767AC, this_rmc, msg_rmc)
        for cid in [0x10C, *range(0x10D, 0x11C), 0x11C]:
            self.mu.mem_write(sm_rmc + 4, struct.pack("<I", 0))
            self.mu.mem_write(
                msg_rmc,
                struct.pack("<HHHH", 0x2103, cid, cid, cid)
                + struct.pack("<32I", *([name_obj] * 32)),
            )
            self._call_clean(0x636767AC, this_rmc, msg_rmc)

        obs2, obs_holder2 = big + 0x26C00, big + 0x2C500
        self.mu.mem_write(obs_holder2, struct.pack("<I", obs2))
        for tag_s in (b"DEC\x00", b"ENC\x00", b"UNK\x00"):
            for mcid in (0x8400, 0x8401, 0x8403, 0x8404, 0x8405, 0x8408, 0x8410):
                self._fresh_vm()
                self.mu.mem_write(name_obj, struct.pack("<2I", name_obj, name_obj + 0x20) + bytes(0x18) + tag_s)
                self.mu.mem_write(this_rmc, bytes(0x300))
                self.mu.mem_write(obs2, struct.pack("<I", name_obj) + bytes(0x2FC))
                self.mu.mem_write(this_rmc, struct.pack("<3I", name_obj, obs_holder2, obs2))
                self.mu.mem_write(msg_rmc, struct.pack("<HH", 0x2103, mcid) + bytes(0x200))
                self._call_clean(0x6365728C, this_rmc, msg_rmc)

    def test_bl_tag_and_remaining_23_s2f_functions_spec_ready_zero_stubs(self) -> None:
        self._fresh_vm()
        big = self.big_buf
        # Initialize BL static vtable/slot constructors
        self._call_clean(0x635EA85C)
        self._call_clean(0x635E4140)
        for i in range(32):
            self.mu.mem_write(0x642FE7DC + 0x48 + 0xC * i, struct.pack("<3I", 0x5D, 0, 0x63838579))

        obj_bl, arg_bl = big + 0x1000, big + 0x1800
        self.mu.mem_write(obj_bl, bytes(0x600))
        self.mu.mem_write(arg_bl, bytes(0x600))
        # Seed real .data BL vtable 0x644fc6a8 on obj_bl
        self.mu.mem_write(obj_bl, struct.pack("<I", 0x644FC6A8))

        # 19 BL S2F functions (including 0x6385e054 + continuation body 0x6385e444..0x638601f2 at 0x6385e3f8)
        for fv, args in (
            (0x63857404, (obj_bl, arg_bl)),
            (0x63857BE4, (obj_bl,)),
            (0x63857E08, (obj_bl, arg_bl)),
            (0x63857EA0, (obj_bl, arg_bl)),
            (0x63857FA0, (obj_bl, arg_bl)),
            (0x63859160, (obj_bl,)),
            (0x6385926C, (obj_bl, arg_bl)),
            (0x638593A0, (obj_bl, arg_bl)),
            (0x63859DFA, (obj_bl, arg_bl)),
            (0x63859EF2, (obj_bl, arg_bl)),
            (0x6385A1E2, (obj_bl, arg_bl)),
            (0x6385A2EA, (obj_bl, arg_bl)),
            (0x6385A3FA, (obj_bl, arg_bl)),
            (0x6385A506, (obj_bl, arg_bl)),
            (0x6385AD36, (obj_bl, arg_bl)),
            (0x6385ADFE, (obj_bl, arg_bl)),
            (0x63860350, (obj_bl, arg_bl)),
        ):
            self._call_clean(fv, *args)

        # Verify 0x6385e054 across all 8 cmd inputs (0..7) reaches continuation body 0x6385e444..0x638601f2 (0x6385e3f8)
        cont_pcs: set[int] = set()
        h = self.mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, addr, _sz, _d: cont_pcs.add(addr),
            begin=0x6385E444,
            end=0x638601F2,
        )
        try:
            for cmd_r0 in range(8):
                self._call_clean(0x6385E054, cmd_r0, 0xF0)
                if cmd_r0 <= 4:
                    self._call_clean(0x6385E054, cmd_r0, 0)
        finally:
            self.mu.hook_del(h)
        self.assertGreaterEqual(len(cont_pcs), 70)

        # Remaining 5 non-2F BL functions (0x63838fde, 0x63857328, 0x6385b808, 0x6385c454, 0x6385c5c8) -> 36/36 BL complete
        for fv in (0x63838FDE, 0x63857328, 0x6385B808, 0x6385C454):
            self._call_clean(fv, obj_bl, arg_bl)
        self._call_clean(0x6385C5C8)

        # 0x63669620 (.data 0x64515900 state machine) & 0x639bc2b4 (.data 0x64550ed8 state machine)
        sm1, sm2, sname, holder = big + 0x30000, big + 0x31000, big + 0x32000, big + 0x33000
        self.mu.mem_write(sname, b"TEST\x00" + bytes(0x40))
        self.mu.mem_write(holder, struct.pack("<I", sm1))
        for b8 in (0, 1):
            self.mu.mem_write(sm1, bytes(0x600))
            self.mu.mem_write(sm1, struct.pack("<II", sname, 1))
            self.mu.mem_write(sm1 + 8, bytes([b8]))
            self._call_clean(0x63669620, holder, arg_bl)
            self.mu.mem_write(sm2, bytes(0x400))
            self.mu.mem_write(sm2, struct.pack("<II", sname, 1))
            self.mu.mem_write(sm2 + 8, bytes([b8]))
            self._call_clean(0x639BC2B4, sm2, arg_bl)

        # 0x636b1c30 across [r4+0xf8] != 1 and == 1 (with concrete .data vtable 0x644e9bd0)
        pkt_ctx, obj_6b = big + 0x34000, big + 0x34800
        self.mu.mem_write(pkt_ctx, bytes(0x200))
        self.mu.mem_write(obj_6b, struct.pack("<I", 0x644E9BD0) + bytes(0x200))
        self._call_clean(0x636B1C30, obj_6b, pkt_ctx)
        self.mu.mem_write(pkt_ctx + 0xF8, struct.pack("<I", 1))
        self._call_clean(0x636B1C30, obj_6b, pkt_ctx)

        # 0x639bd964 across [sl] modes
        va_box, nbox = big + 0x35000, big + 0x35200
        self.mu.mem_write(va_box, struct.pack("<I", 0x74001000))
        self.mu.mem_write(nbox, struct.pack("<2I", nbox, nbox + 0x20) + b"\x00" * 24 + b"BD\x00")
        self._call_clean(0x639BD964, nbox, big + 0x35100, 0x100, va_box)


if __name__ == "__main__":
    unittest.main()
