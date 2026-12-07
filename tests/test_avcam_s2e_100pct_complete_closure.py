"""5-binary linked Unicorn 100% shard closure for S2E_display_audio.json (E6009).

Extends the 5-binary linked Unicorn VM from ``E6007`` (``av-cam.bin`` +
``vmlinux.bin`` + ``osal_uipc.ko`` + ``liro.ko`` + ``backup.ko`` initialized
against ``CX62600_UC2.bin`` and ``kemco.txt`` ``memrsv=`` regions) with the
Linux ``task_struct->stack`` backpointer (``[tasks + 8] = threads``), ARM
``TPIDRURO`` TCB pointer (``UC_ARM_REG_C13_C0_3``), SRAM ``0xFE000000``
aperture, and relocated ``-fPIC`` ``.data`` C++ vtables to close 100.00% of
``docs/avcam-map/shards/S2E_display_audio.json``:
- Final 4 Shard-2E tags promoted ``DECOMPILED -> SPEC_READY`` (``6 -> 10 / 10 = 100%``):
  ``AVIO`` (all 47 referencing Glee functions), ``SYSV`` (all 8 referencing
  functions ``0x636d8348..0x63a87e60``), ``SndINF`` (all 7 referencing functions
  ``0x639cefb0..0x639dc90c``), and ``Sysv`` (``0x636d8844`` full worker cycle on
  OSAL queue ``0x00c2019f``).
- Final 3 Shard-2E functions promoted ``DECOMPILED -> SPEC_READY`` (``47 -> 50 / 50 = 100%``):
  ``0x6360fb9a`` (``0x6360fb98``), ``0x636d8844``, and ``0x639dc6a8``.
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
import tests.test_avcam_s2e_5binary_spec_ready_closure as _s2e_base  # noqa: E402

HAVE_RUNTIME = _s2e_base.HAVE_RUNTIME

if HAVE_RUNTIME:
    from unicorn import UC_ARCH_ARM, UC_MODE_THUMB, Uc
    from unicorn.arm_const import (
        UC_ARM_REG_C13_C0_3,
        UC_ARM_REG_LR,
        UC_ARM_REG_PC,
        UC_ARM_REG_R0,
        UC_ARM_REG_R4,
        UC_ARM_REG_SP,
    )


class OfflineS2E100PctClosureTests(unittest.TestCase):
    """Offline CI checks verifying 100.00% S2E maturity and synthetic 64-bit max delta."""

    def test_s2e_shard_is_100_percent_spec_ready(self) -> None:
        map_dir = ROOT / "docs" / "avcam-map"
        shards = dashboard.load_shards(map_dir)
        dashboard.validate(shards, dashboard.load_denominators(map_dir))
        s2e = shards["2E"]
        for mmio in s2e["items"]["mmio"]:
            self.assertEqual(mmio["state"], "SPEC_READY", mmio["page"])
        for tag in s2e["items"]["tags"]:
            self.assertEqual(tag["state"], "SPEC_READY", tag["tag"])
        self.assertEqual(len(s2e["items"]["mmio"]), 26)
        self.assertEqual(len(s2e["items"]["tags"]), 10)
        fn_counts = s2e["functions"]
        self.assertEqual(
            fn_counts,
            {
                "total": 50,
                "unmapped": 0,
                "located": 0,
                "decompiled": 0,
                "spec_ready": 50,
                "entry_points": fn_counts["entry_points"],
            },
        )
        computed = dashboard.compute(shards)
        self.assertGreater(computed["overall"], 0.79)

    @unittest.skipUnless(HAVE_RUNTIME, "Unicorn not installed")
    def test_synthetic_64bit_elapsed_max_tracker_in_unicorn(self) -> None:
        """Clean-room Thumb-2 fixture modeling 0x636d88e4..0x636d88f8 64-bit max delta update."""
        # r0 = [start_lo, start_hi, end_lo, end_hi, max_lo, max_hi]:
        #   push {r4, r5, lr}
        #   ldrd r2, r3, [r0, #8]; ldrd r4, r5, [r0, #0]
        #   subs r2, r2, r4; sbc.w r3, r3, r5
        #   ldrd r4, r5, [r0, #16]
        #   cmp r4, r2; sbcs.w r5, r5, r3; bhs skip
        #   strd r2, r3, [r0, #16]
        #   skip: pop {r4, r5, pc}
        code = bytes.fromhex(
            "30b5d0e90223d0e90045"
            "121b63eb0503"
            "d0e90445"
            "944275eb030501d2"
            "c0e90423"
            "30bd"
        )
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x10000, 0x2000)
        mu.mem_write(0x10000, code)
        for start, end, cur_max, want_max in (
            (100, 350, 200, 250),
            (100, 250, 400, 400),
            (0xFFFFFFF0, 0x100000020, 0x10, 0x30),
        ):
            mu.mem_write(0x11000, struct.pack("<3Q", start, end, cur_max))
            mu.reg_write(UC_ARM_REG_R0, 0x11000)
            mu.reg_write(UC_ARM_REG_SP, 0x11F00)
            mu.reg_write(UC_ARM_REG_LR, 0x10801)
            mu.emu_start(0x10001, 0x10800, count=25)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x10800)
            got = struct.unpack("<Q", mu.mem_read(0x11010, 8))[0]
            self.assertEqual(got, want_max)


class LinkedS2E100PctClosureReplayTests(unittest.TestCase):
    """5-binary linked Unicorn replays closing AVIO, SYSV, SndINF, Sysv, and final 3 S2E functions."""

    @classmethod
    def setUpClass(cls) -> None:
        _s2e_base.LinkedS2E5BinaryClosureReplayTests.setUpClass()
        cls.vm = _s2e_base.LinkedS2E5BinaryClosureReplayTests(
            "test_aip_pnl_sysnd_and_sndrmc_tags_spec_ready_zero_stubs"
        )
        cls.mu = _s2e_base.LinkedS2E5BinaryClosureReplayTests.mu
        cls.big_buf = _s2e_base.LinkedS2E5BinaryClosureReplayTests.big_buf
        cls.tasks = _s2e_base.LinkedS2E5BinaryClosureReplayTests.tasks
        cls.threads = _s2e_base.LinkedS2E5BinaryClosureReplayTests.threads
        try:
            cls.mu.mem_map(0xFE000000, 0x10000)
        except Exception:
            pass

    def _call_clean(self, fn_va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
        return self.vm._call_clean(fn_va, r0, r1, r2, r3)

    def _fresh_vm(self) -> None:
        self.vm._reset_vm()
        self.mu.mem_write(self.tasks + 8, struct.pack("<I", self.threads))
        tcb = 0x710FD000
        self.mu.mem_write(tcb + 0x18, struct.pack("<I", 1))
        self.mu.mem_write(tcb + 0x24, struct.pack("<I", 1))
        self.mu.reg_write(UC_ARM_REG_C13_C0_3, tcb)

    def test_avio_all_47_referencing_functions_spec_ready_zero_stubs(self) -> None:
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
        self.mu.mem_write(glee, struct.pack("<4I", 0x644E5DB8, pwr, gin, gout))
        self.mu.mem_write(glee + 0x18, struct.pack("<I", obs))
        self.mu.mem_write(pwr, struct.pack("<3I", 0x644E5DE0, gin, gout))
        self.mu.mem_write(gin, struct.pack("<2I", 0x644E5D68, pwr))
        self.mu.mem_write(gout, struct.pack("<2I", 0x644E5DC8, pwr))

        # Glee (5), GleeInput (8), GleeOutput (8), GleePower (10), glee_drv (16) = all 47 [AVIO] functions
        self._call_clean(0x63622590, glee)
        self._call_clean(0x636226E0, glee)
        self._call_clean(0x63622100, glee, 0)
        for cmd_id in (0, 1, 5, 0x3A):
            self.mu.mem_write(arg, struct.pack("<I", cmd_id) + bytes(0x40))
            self._call_clean(0x63622100, glee, arg)
        self._call_clean(0x636223E8, glee)
        for init_b in (0, 1):
            self.mu.mem_write(0x6445CF53, bytes([init_b]))
            self._call_clean(0x63622488, glee, 0)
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
        for fv in (
            0x63622850,
            0x636228E8,
            0x63622928,
            0x63622B24,
            0x63622C70,
            0x63622DB8,
            0x63622F7C,
            0x63623124,
        ):
            self._call_clean(fv, gout, arg)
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

    def test_sysv_and_sysv_worker_tags_and_0x636d8844_spec_ready_zero_stubs(self) -> None:
        big = self.big_buf

        # 1. Sysv tag + S2E function 0x636d8844 -> 0x636d8912 (complete worker iteration on 0x00c2019f)
        self._fresh_vm()
        mptr_box = big + 0x5000
        self._call_clean(0x635DD4AC, 0x00C2019F, mptr_box, 32, 0)
        mptr = struct.unpack("<I", self.mu.mem_read(mptr_box, 4))[0]
        self.mu.mem_write(mptr, bytes(32))
        self._call_clean(0x635DD3E8, 0x00C2019F, mptr)
        self.mu.mem_write(0x6445D284, b"\x01\x00\x01\x00")
        self.vm.stub_hits.clear()
        self.vm._call_raw(0x636D8844 | 1, until=0x636D8912)
        self.assertEqual(self.vm.stub_hits, [])

        # 2. SYSV tag: 0x636d8348 worker across all 5 TBH / out-of-range cases (cmd = 0..4, cmd=3 shutdown!)
        for msg_cmd in range(5):
            self._fresh_vm()
            self._call_clean(0x635DD4AC, 0x00C20219, mptr_box, 32, 0)
            mptr2 = struct.unpack("<I", self.mu.mem_read(mptr_box, 4))[0]
            self.mu.mem_write(mptr2, struct.pack("<II", msg_cmd, 0) + bytes(24))
            self._call_clean(0x635DD3E8, 0x00C20219, mptr2)
            self.vm.stub_hits.clear()
            self.vm._call_raw(0x636D8348 | 1, until=0x636D855E)
            self.assertEqual(self.vm.stub_hits, [])
            self.assertEqual(self.mu.reg_read(UC_ARM_REG_R4), 1 if msg_cmd == 3 else 0)

        # 3. Remaining 7 SYSV functions (0x63a8765c..0x63a87e60)
        self._fresh_vm()
        sub_s, leaf = big + 0x12000, big + 0x15000
        self.mu.mem_write(sub_s, bytes(0x400))
        self.mu.mem_write(leaf, bytes(0x200))
        for o in range(0, 0x300, 4):
            self.mu.mem_write(sub_s + o, struct.pack("<I", big + 0x13000))
        self.mu.mem_write(sub_s + 0x100, struct.pack("<I", 1))
        self.mu.mem_write(0x643A726C + 0x8C, struct.pack("<I", sub_s))
        self.mu.mem_write(0x643A726C + 0x2FC, struct.pack("<I", leaf))
        for fv in (0x63A8765C, 0x63A87974, 0x63A879B4, 0x63A87A44, 0x63A87C90, 0x63A87DF0):
            self._call_clean(fv, big + 0x10000, big + 0x11000)

        self.mu.mem_write(0x643A726C + 0x8C, struct.pack("<I", 0xFE000000))
        self.mu.mem_write(big + 0x10000, bytes(0x600))
        self.mu.mem_write(big + 0x10000 + 0x50, struct.pack("<I", 2))
        for o in range(4, 0x200, 4):
            self.mu.mem_write(big + 0x14000 + o, struct.pack("<I", leaf))
        self.mu.mem_write(big + 0x14000, struct.pack("<I", 0x64500928))
        self._call_clean(0x63A87E60, big + 0x10000, big + 0x16000, big + 0x14000)

    def test_sndinf_tag_and_0x6360fb9a_0x639dc6a8_spec_ready_zero_stubs(self) -> None:
        self._fresh_vm()
        big = self.big_buf

        # 1. 0x6360fb9a (pre-push 0x6360fb98)
        obj_60, arg_60, sub_60 = big + 0x18000, big + 0x19000, big + 0x1A000
        self.mu.mem_write(sub_60, bytes(0x400))
        for o in range(0, 0x400, 4):
            self.mu.mem_write(obj_60 + o, struct.pack("<I", sub_60))
            self.mu.mem_write(arg_60 + o, struct.pack("<I", sub_60))
        self._call_clean(0x6360FB98, obj_60, arg_60)

        # 2. All 7 SndINF functions (incl. 0x639dc6a8): 0x639cefb0, 0x639d0068, 0x639d0240, 0x639d035c, 0x639d0e20, 0x639dc6a8, 0x639dc90c
        name_obj, obj, arg, obs2, parent2, target2, cfg_buf, sm_holder, sm_obj = (
            big + 0x2A000,
            big + 0x30000,
            big + 0x42000,
            big + 0x44000,
            big + 0x45000,
            big + 0x46000,
            big + 0x47000,
            big + 0x4A000,
            big + 0x4A200,
        )
        self.mu.mem_write(name_obj, struct.pack("<2I", name_obj, name_obj + 0x20) + bytes(0x18) + b"DEC\x00")
        self.mu.mem_write(obs2, struct.pack("<2I", 0x644E72D0, parent2) + bytes(0x100))
        self.mu.mem_write(parent2, struct.pack("<2I", name_obj, target2) + bytes(0x100))
        self.mu.mem_write(target2, struct.pack("<I", name_obj) + bytes(0x2FC))
        self.mu.mem_write(sm_obj, struct.pack("<2I", name_obj, 1) + bytes(0x400))
        self.mu.mem_write(sm_holder, struct.pack("<I", sm_obj))
        self.mu.mem_write(cfg_buf, struct.pack("<I", name_obj) + bytes(0x1FFC))
        self.mu.mem_write(cfg_buf + 0x1C, struct.pack("<BBHH", 2, 2, 16, 48000))
        self.mu.mem_write(cfg_buf + 0x4C, b"\x10")
        self.mu.mem_write(obj, struct.pack("<I", cfg_buf) * 0x4000)
        self.mu.mem_write(obj, struct.pack("<2I", name_obj, sm_holder))
        self._call_clean(0x63D5A064, obj)
        self.mu.mem_write(obj + 0x10 + 0x6F8, struct.pack("<I", 1))
        self.mu.mem_write(obj + 0x10 + 0x7E0, struct.pack("<3I", cfg_buf, cfg_buf, cfg_buf))
        self.mu.mem_write(obj + 0x2650, struct.pack("<I", 0x20))
        self.mu.mem_write(obj + 0xE970, struct.pack("<I", obs2))
        self.mu.mem_write(arg, struct.pack("<I", obs2) + bytes(0x400))

        self._call_clean(0x639CEFB0, obj, arg)
        self._call_clean(0x639D0E20, obj, 1)

        obj_dc, arg_dc, sub_dc = big + 0x50000, big + 0x52000, big + 0x54000
        self.mu.mem_write(sub_dc, bytes(0x400))
        for o in range(0, 0x200, 4):
            self.mu.mem_write(sub_dc + o, struct.pack("<I", name_obj))
        self.mu.mem_write(obj_dc, bytes(0x1000))
        for o in range(0, 0x400, 4):
            self.mu.mem_write(obj_dc + o, struct.pack("<I", sub_dc))
        self.mu.mem_write(obj_dc, struct.pack("<I", name_obj))
        self.mu.mem_write(arg_dc, bytes(0x400))
        for fv in (0x639D0068, 0x639D0240, 0x639D035C, 0x639DC90C, 0x639DC6A8):
            self._call_clean(fv, obj_dc, arg_dc)


if __name__ == "__main__":
    unittest.main()
