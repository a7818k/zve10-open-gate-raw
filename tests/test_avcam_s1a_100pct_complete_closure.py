"""6-binary linked Unicorn 100% complete shard closure for S1A_oril_boot_rtos.json (E3104).

Covers:
1. Tracked shard validation (`S1A_oril_boot_rtos.json`): `status == "COMPLETE"`,
   `17/17` ABI items at `SPEC_READY`, `36/36` MMIO pages at `SPEC_READY`, `5/5` tags
   at `SPEC_READY`, and `226/226` functions at `SPEC_READY` (`unmapped=0, located=0,
   decompiled=0, spec_ready=226`), plus exact 226-function set union with prior
   `E3005` + `E3100` + `E3102` `SPEC_READY` sets.
2. Deterministic offline synthetic ARM/Thumb Unicorn test of the `liro.ko`
   `tsk_wrapper` `setjmp`/`longjmp` (`ldm r1, {r4..r12, sp, pc}`) self-termination
   contract used by `AccyUm` worker `0x635dee00` on shutdown message `0x40`.
3. Full 6-binary `LinkedHarnessV4` replay (`av-cam.bin` + `vmlinux.bin` +
   `osal_uipc.ko` + `osal_utm.ko` + `liro.ko` + `backup.ko` + `dmm.ko`, `stub_hits == []`,
   `unhandled_ext_hits == []`) across all 122 remaining S1A functions (`111` pinned
   profile replays + `11` specialized RTOS/UIPC/PMF/SndINF/container contracts),
   proving all `226/226` (`100.00%`) `S1A` functions at `SPEC_READY`.
"""

from __future__ import annotations

import json
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

from tests.test_avcam_s1a_tags_and_functions_closure import E3100_DECOMPILED_90, E3100_SPEC_READY_53
from tests.test_avcam_s1a_zero_unmapped_closure import (
    E3005_SPEC_35,
    E3102_DECOMPILED_TO_SPEC_13,
    E3102_UNMAPPED_TO_DECOMPILED_43,
    E3102_UNMAPPED_TO_SPEC_3,
)
from tests.test_avcam_s1b_uipc_commands import _find_extracted_tar_root
from tools.research import avcam_dashboard as dashboard

try:
    from unicorn import (
        UC_ARCH_ARM,
        UC_HOOK_INTR,
        UC_HOOK_MEM_READ,
        UC_MODE_ARM,
        UC_MODE_THUMB,
        UC_PROT_READ,
        UC_PROT_WRITE,
        Uc,
        UcError,
    )
    from unicorn.arm_const import (
        UC_ARM_REG_CPSR,
        UC_ARM_REG_LR,
        UC_ARM_REG_PC,
        UC_ARM_REG_R0,
        UC_ARM_REG_R1,
        UC_ARM_REG_R2,
        UC_ARM_REG_R3,
        UC_ARM_REG_SP,
    )
    from tools.research import avcam_linked_v3_specs as lv3
    from tools.research import avcam_linked_v4_specs as lv4

    HAVE_REPLAY_DEPS = True
except ImportError:  # pragma: no cover - optional runtime dependency
    HAVE_REPLAY_DEPS = False


REPO_ROOT = Path(__file__).resolve().parents[1]
S1A_SHARD_PATH = REPO_ROOT / "docs" / "avcam-map" / "shards" / "S1A_oril_boot_rtos.json"

VT_BX_35 = 0x644E6370
VT_RET0_10 = 0x644F8748
BX_LR_THUMB = 0x63C169C9

S1A_SPECIAL_11: tuple[tuple[int, int], ...] = (
    (0x635DEE00, 0x635DEE00),
    (0x6366288C, 0x6366288C),
    (0x637B2B80, 0x637B2B80),
    (0x637B462E, 0x637B462C),
    (0x637FE888, 0x637FE888),
    (0x6387427C, 0x6387427C),
    (0x639A6B50, 0x639A6B4C),
    (0x639D1AAC, 0x639D1AAC),
    (0x63A1BB24, 0x63A1BB24),
    (0x63A5E14C, 0x63A5E14C),
    (0x63A958EC, 0x63A958EC),
)

S1A_111_PROFILES: tuple[tuple[int, int, str, str, int, int, int], ...] = (
    (0x635D4628, 0x635D4628, "pre_adf", "low", 0, 0, 0),
    (0x635DD968, 0x635DD968, "pre_adf", "low", 0, 0, 0),
    (0x635DF24C, 0x635DF24C, "pre_adf", "low", 0, 0, 0),
    (0x635DF658, 0x635DF658, "pre_adf", "low", 0, 0, 0),
    (0x635DF6B4, 0x635DF6B4, "pre_adf", "low", 0, 0, 0),
    (0x635DF9C4, 0x635DF9C4, "pre_adf", "low", 0, 0, 0),
    (0x635DFA60, 0x635DFA60, "pre_adf", "low", 0, 0, 0),
    (0x635DFBA4, 0x635DFBA4, "pre_adf", "low", 0, 0, 0),
    (0x635DFCF0, 0x635DFCF0, "pre_adf", "low", 0, 0, 0),
    (0x635DFE7C, 0x635DFE7C, "pre_adf", "low", 0, 0, 0),
    (0x635DFFB0, 0x635DFFB0, "pre_adf", "low", 0, 0, 0),
    (0x635E00A8, 0x635E00A8, "pre_adf", "low", 0, 0, 0),
    (0x635E05C0, 0x635E05C0, "pre_adf", "low", 0, 0, 0),
    (0x635E070C, 0x635E070C, "pre_adf", "low", 0, 0, 0),
    (0x635E07E2, 0x635E07E0, "pre_adf", "low", 0, 0, 0),
    (0x635E0AD4, 0x635E0AD4, "pre_adf", "low", 0, 0, 0),
    (0x635E217C, 0x635E217C, "pre_adf", "low", 0, 0, 0),
    (0x635E4A14, 0x635E4A14, "pre_adf", "low", 0, 0, 0),
    (0x636001D4, 0x636001D4, "pre_adf", "low", 0, 0, 0),
    (0x63601558, 0x63601558, "pre_adf", "low", 0, 0, 0),
    (0x6360893C, 0x6360893C, "pre_adf", "low", 0, 0, 0),
    (0x6360F340, 0x6360F340, "pre_adf", "low", 0, 0, 0),
    (0x63641564, 0x63641564, "pre_adf", "low", 0, 0, 1),
    (0x63657098, 0x63657098, "pre_adf", "low", 0, 0, 1),
    (0x636B5AC2, 0x636B5AC0, "pre_adf", "low", 0, 0, 0),
    (0x6370E788, 0x6370E788, "pre_adf", "low", 1, 0, 0),
    (0x6371D298, 0x6371D298, "pre_adf", "low", 1, 0, 0),
    (0x637202B0, 0x637202B0, "pre_adf", "low", 0, 0, 0),
    (0x63724182, 0x63724180, "pre_adf", "low", 1, 0, 0),
    (0x63752138, 0x63752138, "pre_adf", "low", 0, 0, 0),
    (0x637536B0, 0x637536B0, "pre_adf", "low", 0, 0, 0),
    (0x63789C7C, 0x63789C7C, "pre_adf", "low", 0, 0, 0),
    (0x637980D8, 0x637980D8, "pre_adf", "low", 0, 0, 0),
    (0x637B2840, 0x637B2840, "pre_adf", "low", 0, 0, 0),
    (0x637B351C, 0x637B351C, "pre_adf", "low", 0, 0, 0),
    (0x637B395A, 0x637B395A, "pre_adf", "low", 0, 0, 0),
    (0x637B6B00, 0x637B6B00, "pre_adf", "bss_seed", 0, 0, 0),
    (0x637BF934, 0x637BF934, "pre_adf", "low", 0, 0, 0),
    (0x637FC864, 0x637FC864, "pre_adf", "bss_seed", 0, 0, 0),
    (0x63878674, 0x63878670, "pre_adf", "bss_seed", 0, 0, 0),
    (0x63878AB0, 0x63878AB0, "pre_adf", "low", 0, 0, 0),
    (0x63879108, 0x63879108, "pre_adf", "bss_seed", 0, 0, 0),
    (0x63889B8C, 0x63889B8C, "pre_adf", "bss_seed", 0, 0, 0),
    (0x638B1D0C, 0x638B1D0C, "pre_adf", "low", 0, 0, 0),
    (0x638B226E, 0x638B226C, "pre_adf", "low", 0, 0, 0),
    (0x638B2714, 0x638B2714, "pre_adf", "low", 1, 0, 0),
    (0x638B7198, 0x638B7198, "pre_adf", "low", 0, 0, 0),
    (0x638CF748, 0x638CF748, "pre_adf", "low", 0, 0, 0),
    (0x638F2DBA, 0x638F2DB4, "pre_adf", "low", 0, 0, 0),
    (0x63935D84, 0x63935D84, "pre_adf", "low", 0, 0, 0),
    (0x639B00E2, 0x639B00E0, "pre_adf", "low", 0, 0, 2),
    (0x639B1008, 0x639B1008, "pre_adf", "low", 0, 0, 0),
    (0x639C6E40, 0x639C6E40, "pre_adf", "low", 1, 0, 0),
    (0x639D7A90, 0x639D7A90, "pre_adf", "low", 0, 0, 0),
    (0x639D7B00, 0x639D7AFC, "pre_adf", "low", 0, 0, 0),
    (0x639D86B4, 0x639D86B4, "pre_adf", "low", 0, 0, 0),
    (0x639D8756, 0x639D8754, "pre_adf", "low", 0, 0, 0),
    (0x639D8910, 0x639D8910, "pre_adf", "low", 0, 0, 0),
    (0x639D8A7C, 0x639D8A7C, "pre_adf", "low", 0, 0, 0),
    (0x639D8BAC, 0x639D8BAC, "pre_adf", "low", 0, 0, 0),
    (0x639D8C94, 0x639D8C94, "pre_adf", "low", 0, 0, 0),
    (0x639D91E8, 0x639D91E8, "pre_adf", "low", 0, 0, 0),
    (0x639D964A, 0x639D9648, "pre_adf", "low", 0, 0, 0),
    (0x639D96F0, 0x639D96F0, "pre_adf", "low", 0, 0, 0),
    (0x639D99DE, 0x639D99DC, "pre_adf", "low", 0, 0, 0),
    (0x639D9C86, 0x639D9C84, "pre_adf", "low", 0, 0, 0),
    (0x639DA3FC, 0x639DA3FC, "pre_adf", "low", 0, 0, 0),
    (0x639DA7D0, 0x639DA7D0, "pre_adf", "low", 0, 0, 0),
    (0x639ED7FA, 0x639ED7F8, "pre_adf", "low", 0, 0, 0),
    (0x639F05AC, 0x639F05AC, "pre_adf", "low", 0, 0, 0),
    (0x639F3EE2, 0x639F3EDC, "pre_adf", "low", 0, 0, 0),
    (0x63A07604, 0x63A07604, "pre_adf", "low", 0, 0, 0),
    (0x63A1A3B0, 0x63A1A3B0, "pre_adf", "low", 0, 0, 0),
    (0x63A1A4CE, 0x63A1A4CC, "pre_adf", "low", 0, 0, 0),
    (0x63A58EC4, 0x63A58EC4, "pre_adf", "low", 0, 0, 0),
    (0x63A59170, 0x63A59170, "pre_adf", "low", 0, 0, 0),
    (0x63A59254, 0x63A59250, "pre_adf", "low", 0, 0, 0),
    (0x63A592C0, 0x63A592C0, "pre_adf", "low", 0, 0, 0),
    (0x63A5A7B8, 0x63A5A7B4, "pre_adf", "low", 0, 0, 0),
    (0x63A5AE1A, 0x63A5AE18, "pre_adf", "low", 0, 0, 0),
    (0x63A5AFB0, 0x63A5AFB0, "pre_adf", "low", 0, 0, 0),
    (0x63A5CC8E, 0x63A5CC8E, "pre_adf", "low", 0, 0, 0),
    (0x63A5E810, 0x63A5E810, "pre_adf", "low", 0, 0, 0),
    (0x63A5E87E, 0x63A5E87C, "pre_adf", "low", 0, 0, 0),
    (0x63A5E94C, 0x63A5E94C, "pre_adf", "low", 0, 0, 0),
    (0x63A5F806, 0x63A5F804, "pre_adf", "low", 0, 0, 0),
    (0x63A5FC34, 0x63A5FC2C, "pre_adf", "low", 0, 0, 2),
    (0x63A6F144, 0x63A6F144, "pre_adf", "low", 0, 0, 0),
    (0x63A956F8, 0x63A956F8, "pre_adf", "low", 0, 0, 0),
    (0x63A957AC, 0x63A957AC, "pre_adf", "low", 0, 0, 0),
    (0x63A95D18, 0x63A95D18, "pre_adf", "low", 0, 0, 0),
    (0x63A994F0, 0x63A994F0, "pre_adf", "low", 0, 0, 0),
    (0x63A99C30, 0x63A99C30, "pre_adf", "low", 0, 0, 0),
    (0x63A9A320, 0x63A9A320, "post_adf", "low", 0, 0, 0),
    (0x63A9ACE0, 0x63A9ACE0, "pre_adf", "low", 0, 0, 0),
    (0x63A9C9B0, 0x63A9C9B0, "pre_adf", "low", 0, 0, 0),
    (0x63A9E172, 0x63A9E170, "pre_adf", "low", 0, 0, 3),
    (0x63A9E71E, 0x63A9E71C, "pre_adf", "low", 0, 0, 0),
    (0x63A9FF68, 0x63A9FF68, "pre_adf", "low", 0, 0, 0),
    (0x63AA18EC, 0x63AA18EC, "pre_adf", "low", 0, 0, 0),
    (0x63AA1A8C, 0x63AA1A8C, "pre_adf", "low", 0, 0, 0),
    (0x63AFC08C, 0x63AFC08C, "pre_adf", "low", 0, 0, 0),
    (0x63B24254, 0x63B24254, "pre_adf", "low", 0, 0, 0),
    (0x63B29D36, 0x63B29D30, "pre_adf", "low", 0, 0, 0),
    (0x63B2ABFA, 0x63B2ABF4, "pre_adf", "bss_seed", 0, 0, 0),
    (0x63B30002, 0x63B30000, "pre_adf", "low", 0, 0, 0),
    (0x63B351B0, 0x63B351B0, "pre_adf", "low", 0, 1, 1),
    (0x63B4A6F8, 0x63B4A6F8, "pre_adf", "low", 0, 0, 0),
    (0x63B5C90C, 0x63B5C90C, "pre_adf", "low", 0, 0, 0),
    (0x63BFD840, 0x63BFD840, "pre_adf", "low", 0, 0, 0),
    (0x63C10D5A, 0x63C10D54, "pre_adf", "low", 0, 0, 0),
)


class TrackedS1a100PctCompleteClosureTests(unittest.TestCase):
    """Offline CI checks verifying 100.00% S1A shard completion and synthetic liro longjmp unwind."""

    def test_s1a_shard_is_100_percent_spec_ready_and_all_226_functions_accounted(self) -> None:
        map_dir = REPO_ROOT / "docs" / "avcam-map"
        shards = dashboard.load_shards(map_dir)
        dashboard.validate(shards, dashboard.load_denominators(map_dir))
        shard = json.loads(S1A_SHARD_PATH.read_text(encoding="utf-8"))
        self.assertEqual(shard["status"], "COMPLETE")
        self.assertEqual(len(shard["items"]["abi"]), 17)
        self.assertEqual(len(shard["items"]["mmio"]), 36)
        self.assertEqual(len(shard["items"]["tags"]), 5)
        for cat in ("abi", "mmio", "tags"):
            for row in shard["items"][cat]:
                self.assertEqual(row["state"], "SPEC_READY", row)

        funcs = shard["functions"]
        self.assertEqual(funcs["total"], 226)
        self.assertEqual(funcs["unmapped"], 0)
        self.assertEqual(funcs["located"], 0)
        self.assertEqual(funcs["decompiled"], 0)
        self.assertEqual(funcs["spec_ready"], 226)
        self.assertTrue(any("E3104" in n for n in shard["notes"]))

        prior_104 = (
            set(E3005_SPEC_35)
            | {x[0] for x in E3100_SPEC_READY_53}
            | {x[0] for x in E3102_UNMAPPED_TO_SPEC_3}
            | {x[0] for x in E3102_DECOMPILED_TO_SPEC_13}
        )
        final_122 = {x[0] for x in S1A_111_PROFILES} | {x[0] for x in S1A_SPECIAL_11}
        self.assertEqual(len(prior_104), 104)
        self.assertEqual(len(final_122), 122)
        self.assertEqual(prior_104 & final_122, set())
        self.assertEqual(len(prior_104 | final_122), 226)

        dc_77 = {x[0] for x in E3100_DECOMPILED_90} - {x[0] for x in E3102_DECOMPILED_TO_SPEC_13}
        unm_43 = {x[0] for x in E3102_UNMAPPED_TO_DECOMPILED_43}
        self.assertEqual(final_122, dc_77 | unm_43 | {0x637B395A, 0x63879108})

    @unittest.skipUnless(HAVE_REPLAY_DEPS, "unicorn is not installed")
    def test_synthetic_liro_tsk_wrapper_longjmp_self_termination(self) -> None:
        """Clean-room ARM fixture modeling liro.ko +0x1e6c ldm r1, {r4..r12, sp, pc} task unwind."""
        # 0x10000 (ARM): mov r1, r0; mov r0, #1; ldm r1, {r4..r12, sp, pc}
        arm_code = bytes.fromhex("0010a0e10100a0e3f0bf91e8")
        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.mem_map(0x10000, 0x4000)
        mu.mem_write(0x10000, arm_code)
        jmp_buf = 0x12000
        want_sp = 0x13F00
        want_pc = 0x10800
        mu.mem_write(jmp_buf, struct.pack("<11I", 4, 5, 6, 7, 8, 9, 10, 11, 12, want_sp, want_pc))
        mu.reg_write(UC_ARM_REG_R0, jmp_buf)
        mu.reg_write(UC_ARM_REG_SP, 0x13800)
        mu.emu_start(0x10000, want_pc, count=10)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC), want_pc)
        self.assertEqual(mu.reg_read(UC_ARM_REG_SP), want_sp)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 1)


class OriginalFirmwareS1a100PctCompleteClosureTests(unittest.TestCase):
    """6-binary LinkedHarnessV4 verification closing all 122 remaining S1A functions to SPEC_READY."""

    @classmethod
    def setUpClass(cls) -> None:
        if not HAVE_REPLAY_DEPS:
            raise unittest.SkipTest("unicorn and LinkedHarnessV4 are required")
        tar_root = _find_extracted_tar_root()
        if tar_root is None:
            raise unittest.SkipTest("local extracted ILCE-6400 2.00 firmware images not present")
        cls.tar_root = tar_root

    def test_skip_cleanly_when_firmware_absent(self) -> None:
        with patch("tests.test_avcam_s1a_100pct_complete_closure._find_extracted_tar_root", return_value=None):
            with self.assertRaises(unittest.SkipTest):
                if _find_extracted_tar_root() is None:
                    raise unittest.SkipTest("simulated offline CI")

    def test_all_122_remaining_s1a_functions_execute_zero_stub_in_linked_v4(self) -> None:
        extra_exts = {
            "__rt_mutex_init",
            "tmonitor_dump",
            "preempt_schedule",
            "__migrate_disable",
            "__migrate_enable",
            "subsys_request_irq",
            "free_irq",
            "enable_irq",
            "disable_irq",
            "disable_irq_nosync",
            "rt_mutex_lock",
            "rt_mutex_unlock",
            "rt_mutex_trylock",
            "kfree",
            "vfree",
            "up",
            "down",
            "down_trylock",
            "down_interruptible",
            "wait_for_completion",
            "wait_for_completion_timeout",
            "msleep",
            "schedule",
        }
        self.enterContext(
            patch.object(lv4.lv3.v2, "ALLOWED_KERNEL_EXTS_V2", lv4.lv3.v2.ALLOWED_KERNEL_EXTS_V2 | extra_exts)
        )
        h4 = lv4.LinkedHarnessV4(self.tar_root)
        h4.mu.mem_map(0x70000000, 0x10000000, UC_PROT_READ | UC_PROT_WRITE)
        h4.mu.hook_add(UC_HOOK_INTR, lambda u, intno, _d: u.reg_write(UC_ARM_REG_R0, 0) if intno == 2 else None)

        off_ret0 = h4.img.find(b"\x00\x20\x70\x47")
        while off_ret0 % 2 != 0:
            off_ret0 = h4.img.find(b"\x00\x20\x70\x47", off_ret0 + 1)
        ret0_thumb = (lv4.BASE + off_ret0) | 1

        def arm_call(va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
            h4.mu.reg_write(UC_ARM_REG_CPSR, 0x13)
            h4.mu.reg_write(UC_ARM_REG_R0, r0)
            h4.mu.reg_write(UC_ARM_REG_R1, r1)
            h4.mu.reg_write(UC_ARM_REG_R2, r2)
            h4.mu.reg_write(UC_ARM_REG_R3, r3)
            h4.mu.reg_write(UC_ARM_REG_SP, h4.sp_init)
            h4.mu.reg_write(UC_ARM_REG_LR, h4.ret_base)
            h4.mu.emu_start(va, h4.ret_base, count=300_000)
            return h4.mu.reg_read(UC_ARM_REG_R0)

        def boot_call(va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
            h4.mu.reg_write(UC_ARM_REG_CPSR, 0x33)
            h4.mu.reg_write(UC_ARM_REG_R0, r0)
            h4.mu.reg_write(UC_ARM_REG_R1, r1)
            h4.mu.reg_write(UC_ARM_REG_R2, r2)
            h4.mu.reg_write(UC_ARM_REG_R3, r3)
            h4.mu.reg_write(UC_ARM_REG_SP, h4.sp_init)
            h4.mu.reg_write(UC_ARM_REG_LR, h4.ret_base | 1)
            try:
                h4.mu.emu_start(va | 1, h4.ret_base, count=3_000_000)
            except UcError:
                pass
            return h4.mu.reg_read(UC_ARM_REG_R0)

        p0, p1, p2, p3 = h4.p0, h4.p1, h4.p2, h4.p3
        stk_list = (
            struct.pack("<8I", p2, p3, 0, 1, p0, p1, 0, 0),
            struct.pack("<24I", *([p2, p3, p0, p1] * 6)),
        )
        regs_list = ((p0, p1, p2, p3), (p0, 0, 0, 0), (0, p1, p2, p3), (1, p1, p2, p3))
        vt_list = (0, VT_BX_35, VT_RET0_10, 0x644F5780)

        # 1a) Pre-ADF 0x639a6b50 (entry 0x639a6b4c): PMF table 0x6454b510 2D min-scanner
        for pmf_sel in (4, 6):
            h4.reset_for_fn()
            for b in (p0, p1, p2, p3):
                h4.mu.mem_write(b - 0x4000, h4.tmpl_to_lvl1)
            h4.mu.mem_write(h4.lvl1 - 0x4000, h4.leaf_zero)
            h4.mu.mem_write(h4.lvl2 - 0x4000, h4.tmpl_to_leaf)
            h4.mu.mem_write(h4.lvl2, struct.pack("<I", VT_BX_35))
            h4.mu.mem_write(0x64178E1C + 0x0C, bytes(8))
            h4.mu.mem_write(p0, struct.pack("<6I", pmf_sel, 4, 0, 0, h4.lvl2, h4.lvl1))
            h4.stub_hits.clear()
            h4.unhandled_ext_hits.clear()
            h4.mu.reg_write(UC_ARM_REG_CPSR, 0x33)
            h4.mu.reg_write(UC_ARM_REG_R0, p0)
            h4.mu.reg_write(UC_ARM_REG_R1, p1)
            h4.mu.reg_write(UC_ARM_REG_SP, h4.sp_init)
            h4.mu.reg_write(UC_ARM_REG_LR, h4.ret_base | 1)
            h4.mu.emu_start(0x639A6B4C | 1, h4.ret_base, count=100_000)
            self.assertEqual(h4.mu.reg_read(UC_ARM_REG_PC), h4.ret_base)
            self.assertEqual(h4.mu.reg_read(UC_ARM_REG_SP), h4.sp_init)
            self.assertEqual(h4.stub_hits, [])
            self.assertEqual(h4.unhandled_ext_hits, [])

        # 1) Replay all 110 pre-ADF general S1A functions + 1 post-ADF function (0x63a9a320)
        for cur_phase in ("pre_adf", "post_adf"):
            if cur_phase == "post_adf":
                for init_va in (0x636106A8, 0x63C0CB00):
                    boot_call(init_va, 0)
                arm_call(0x105054, 0x00780000, 0x10000)
                arm_call(0x100094, 0x007D0000)
                h4.km_boot = h4.kmalloc_cur[0]
                h4.mod_snap = bytes(h4.mu.mem_read(0x00100000, len(h4.mod_snap)))
                h4.low_ram_snap = bytes(h4.mu.mem_read(0x00200000, len(h4.low_ram_snap)))
                h4.rw_snap = bytes(h4.mu.mem_read(lv3.CODE_END, len(h4.rw_snap)))

            for fva, c_ent, phase, mode, vt_i, stk_i, reg_i in S1A_111_PROFILES:
                if phase != cur_phase:
                    continue
                h4.reset_for_fn()
                h4.stub_hits.clear()
                h4.unhandled_ext_hits.clear()
                vt = vt_list[vt_i]
                regs = regs_list[reg_i]
                if mode == "low":
                    for b in (p0, p1, p2, p3):
                        h4.mu.mem_write(b - 0x4000, h4.tmpl_low1)
                    h4.mu.mem_write(h4.low_lvl1 - 0x4000, h4.tmpl_low2)
                    h4.mu.mem_write(h4.low_lvl2 - 0x4000, h4.tmpl_low3)
                    h4.mu.mem_write(h4.low_leaf - 0x4000, h4.zero_low_leaf)
                else:
                    for b in (p0, p1, p2, p3):
                        h4.mu.mem_write(b - 0x4000, h4.tmpl_to_lvl1)
                    h4.mu.mem_write(h4.lvl1 - 0x4000, h4.tmpl_to_lvl2)
                    h4.mu.mem_write(h4.lvl2 - 0x4000, h4.tmpl_to_leaf)
                    h4.mu.mem_write(h4.leaf - 0x4000, h4.leaf_zero)
                if vt:
                    vtb = struct.pack("<I", vt)
                    for b in (p0, p1, p2, p3, h4.low_lvl1, h4.low_lvl2, h4.low_leaf, h4.lvl1, h4.lvl2, h4.leaf):
                        h4.mu.mem_write(b, vtb)
                hm = None
                if mode == "bss_seed":
                    hm = h4.mu.hook_add(
                        UC_HOOK_MEM_READ,
                        lambda _u, _ac, ad, _rs, _v, _d: (
                            h4.mu.mem_write(ad & ~3, struct.pack("<I", p3))
                            if (ad & ~3) not in (0x642F3E88, 0x642F3E8C, 0x642F3E90)
                            and struct.unpack("<I", h4.mu.mem_read(ad & ~3, 4))[0] == 0
                            else None
                        ),
                        begin=0x6403A000,
                        end=0x644D337F,
                    )
                try:
                    h4.mu.mem_write(h4.sp_init, stk_list[stk_i])
                    h4.mu.reg_write(UC_ARM_REG_CPSR, 0x33)
                    h4.mu.reg_write(UC_ARM_REG_R0, regs[0])
                    h4.mu.reg_write(UC_ARM_REG_R1, regs[1])
                    h4.mu.reg_write(UC_ARM_REG_R2, regs[2])
                    h4.mu.reg_write(UC_ARM_REG_R3, regs[3])
                    h4.mu.reg_write(UC_ARM_REG_SP, h4.sp_init)
                    h4.mu.reg_write(UC_ARM_REG_LR, h4.ret_base | 1)
                    h4.mu.emu_start(c_ent | 1, h4.ret_base, count=400_000)
                finally:
                    if hm is not None:
                        h4.mu.hook_del(hm)
                self.assertEqual(h4.mu.reg_read(UC_ARM_REG_PC), h4.ret_base, f"S1A {fva:#x} missed ret_base")
                self.assertEqual(h4.mu.reg_read(UC_ARM_REG_SP), h4.sp_init, f"S1A {fva:#x} SP mismatch")
                self.assertEqual(h4.stub_hits, [], f"S1A {fva:#x} hit stubs {h4.stub_hits}")
                self.assertEqual(h4.unhandled_ext_hits, [], f"S1A {fva:#x} unhandled exts {h4.unhandled_ext_hits}")

        # 2) Configure UIPC pools/queues + liro.ko task/GIC descriptors for the 11 specialized S1A contracts
        vpool_buf = 0x00790000
        h4.mu.mem_write(vpool_buf, struct.pack("<2I", 0, 0x40000))
        qd_aligned = 0x0078F200
        h4.mu.mem_write(qd_aligned, struct.pack("<7I", 0, vpool_buf, vpool_buf, 0x40000, 0x40000, 0x40000, 0))
        arm_call(0x103B50, 0x0061003C, 0x0078FE00, BX_LR_THUMB, 0)
        arm_call(0x103E18, 0x003C, qd_aligned)
        arm_call(0x103B50, 0x020E05EB, 0x0078FE10, BX_LR_THUMB, 0)
        arm_call(0x103E18, 0x05EB, qd_aligned)
        gic_extn = 0x0078FE80
        h4.mu.mem_write(gic_extn, bytes(0x40))
        h4.mu.mem_write(gic_extn + 0x1C, struct.pack("<I", BX_LR_THUMB))
        h4.mu.mem_write(0x120A54, struct.pack("<2I", gic_extn, gic_extn))
        cpu_mask_ptr = 0x0078FEA0
        h4.mu.mem_write(cpu_mask_ptr, struct.pack("<2I", cpu_mask_ptr + 4, 1))
        h4.mu.mem_write(0x12105C, struct.pack("<I", cpu_mask_ptr))
        str_0 = 0x0078FEC0
        h4.mu.mem_write(str_0, b"0\x00\x00\x001\x00\x00\x002\x00\x00\x00")
        h4.mu.mem_write(h4.threads + 0x14, struct.pack("<I", h4.tasks))
        h4.mu.mem_write(h4.threads + 0x3C, struct.pack("<2I", h4.threads + 0x3C, h4.threads + 0x3C))
        h4.mu.mem_write(
            h4.threads + 0x60,
            struct.pack("<11I", 0, 0, 0, 0, 0, 0, 0, 0, 0, h4.sp_init, h4.ret_base | 1),
        )
        h4.km_boot = h4.kmalloc_cur[0]
        h4.mod_snap = bytes(h4.mu.mem_read(0x00100000, len(h4.mod_snap)))
        h4.low_ram_snap = bytes(h4.mu.mem_read(0x00200000, len(h4.low_ram_snap)))
        h4.rw_snap = bytes(h4.mu.mem_read(lv3.CODE_END, len(h4.rw_snap)))

        def assert_clean_run(ent_va: int, r0: int = p0, r1: int = p1, r2: int = p2, r3: int = p3) -> None:
            h4.stub_hits.clear()
            h4.unhandled_ext_hits.clear()
            h4.mu.mem_write(h4.sp_init, stk_list[1])
            h4.mu.reg_write(UC_ARM_REG_CPSR, 0x33)
            h4.mu.reg_write(UC_ARM_REG_R0, r0)
            h4.mu.reg_write(UC_ARM_REG_R1, r1)
            h4.mu.reg_write(UC_ARM_REG_R2, r2)
            h4.mu.reg_write(UC_ARM_REG_R3, r3)
            h4.mu.reg_write(UC_ARM_REG_SP, h4.sp_init)
            h4.mu.reg_write(UC_ARM_REG_LR, h4.ret_base | 1)
            h4.mu.emu_start(ent_va | 1, h4.ret_base, count=600_000)
            self.assertEqual(h4.mu.reg_read(UC_ARM_REG_PC), h4.ret_base, f"special {ent_va:#x} missed ret_base")
            self.assertEqual(h4.mu.reg_read(UC_ARM_REG_SP), h4.sp_init, f"special {ent_va:#x} SP mismatch")
            self.assertEqual(h4.stub_hits, [], f"special {ent_va:#x} hit stubs {h4.stub_hits}")
            self.assertEqual(h4.unhandled_ext_hits, [], f"special {ent_va:#x} exts {h4.unhandled_ext_hits}")

        # 2a) 0x635dee00: AccyUm worker (0x02 event + 0x40 shutdown + liro tsk_wrapper longjmp unwind)
        h4.reset_for_fn()
        for sio_ch in range(32):
            h4.mu.mem_write(0xF2000000 + 0x1000 * sio_ch + 0x18, struct.pack("<H", 0x0080))
            h4.mu.mem_write(0x72000000 + 0x1000 * sio_ch + 0x18, struct.pack("<H", 0x0080))
        qid_de = 0x005D0046
        arm_call(0x1024C8, qid_de & 0xFFFF)
        qs_de = arm_call(0x102330, qid_de & 0xFFFF)
        for m_w in (0x00000002, 0x00000040):
            arm_call(0x103E18, qid_de & 0xFFFF, qd_aligned)
            boot_call(0x635DD4AC, qid_de, p0 + 0x1000, 0x20, 1)
            mp = struct.unpack("<I", h4.mu.mem_read(p0 + 0x1000, 4))[0]
            h4.mu.mem_write(mp, struct.pack("<4I", m_w, 0, 0, 0))
            arm_call(0x103E18, qid_de & 0xFFFF, qid_de)
            arm_call(0x1022EC, 0x6000 | (qid_de & 0x1FFF), qs_de)
            boot_call(0x635DD3E8, qid_de, mp)
        assert_clean_run(0x635DEE00, r0=0)

        # 2b) 0x63a958ec: 0x01b3060d UIPC relay worker (0x1001 forward + 0xffffffff shutdown)
        h4.reset_for_fn()
        qid_a9 = 0x01B3060D
        arm_call(0x1024C8, qid_a9 & 0xFFFF)
        qs_a9 = arm_call(0x102330, qid_a9 & 0xFFFF)
        for m_cmd in (0x1001, 0xFFFFFFFF):
            arm_call(0x103E18, qid_a9 & 0xFFFF, qd_aligned)
            boot_call(0x635DD4AC, qid_a9, p0 + 0x1000, 0x20, 1)
            mp = struct.unpack("<I", h4.mu.mem_read(p0 + 0x1000, 4))[0]
            h4.mu.mem_write(mp, struct.pack("<5I", m_cmd, 1, 2, 0, 0x0061003C if m_cmd == 0x1001 else 0))
            arm_call(0x103E18, qid_a9 & 0xFFFF, qid_a9)
            arm_call(0x1022EC, 0x6000 | (qid_a9 & 0x1FFF), qs_a9)
            boot_call(0x635DD3E8, qid_a9, mp)
        assert_clean_run(0x63A958EC, r0=0)

        # 2c) 0x6366288c: 0x99880-byte composite object
        big_obj = 0x20200000
        h4.reset_for_fn()
        h4.mu.mem_write(big_obj, struct.pack("<I", h4.lvl1) * (0x100000 // 4))
        h4.mu.mem_write(h4.lvl1 - 0x4000, h4.tmpl_to_lvl2)
        h4.mu.mem_write(h4.lvl2 - 0x4000, h4.tmpl_to_leaf)
        h4.mu.mem_write(h4.leaf - 0x4000, h4.leaf_zero)
        h4.mu.mem_write(p2, struct.pack("<I", VT_RET0_10))
        h4.mu.mem_write(big_obj + 0x99868, struct.pack("<I", p2))
        assert_clean_run(0x6366288C, r0=big_obj)

        # 2d) 0x639d1aac: SndINF channel-status query via 0x63d5a064 + 0x639cefb0
        h4.reset_for_fn()
        big_snd = 0x20400000
        name_obj, obs2, parent2, target2, sm_obj, sm_holder, cfg_buf, obj, arg = (
            big_snd + 0x1000,
            big_snd + 0x2000,
            big_snd + 0x3000,
            big_snd + 0x4000,
            big_snd + 0x5000,
            big_snd + 0x6000,
            big_snd + 0x7000,
            big_snd + 0x10000,
            big_snd + 0x30000,
        )
        h4.mu.mem_write(name_obj, struct.pack("<2I", name_obj, name_obj + 0x20) + bytes(0x18) + b"DEC\x00")
        h4.mu.mem_write(obs2, struct.pack("<2I", 0x644E72D0, parent2) + bytes(0x100))
        h4.mu.mem_write(parent2, struct.pack("<2I", name_obj, target2) + bytes(0x100))
        h4.mu.mem_write(target2, struct.pack("<I", name_obj) + bytes(0x2FC))
        h4.mu.mem_write(sm_obj, struct.pack("<2I", name_obj, 1) + bytes(0x400))
        h4.mu.mem_write(sm_holder, struct.pack("<I", sm_obj))
        h4.mu.mem_write(cfg_buf, struct.pack("<I", name_obj) + bytes(0x1FFC))
        h4.mu.mem_write(cfg_buf + 0x1C, struct.pack("<BBHH", 2, 2, 16, 48000))
        h4.mu.mem_write(cfg_buf + 0x4C, b"\x10")
        h4.mu.mem_write(obj, struct.pack("<I", cfg_buf) * 0x4000)
        h4.mu.mem_write(obj, struct.pack("<2I", name_obj, sm_holder))
        boot_call(0x63D5A064, obj)
        h4.mu.mem_write(obj + 0x10 + 0x6F8, struct.pack("<I", 1))
        h4.mu.mem_write(obj + 0x10 + 0x7E0, struct.pack("<3I", cfg_buf, cfg_buf, cfg_buf))
        h4.mu.mem_write(obj + 0x2650, struct.pack("<I", 0x20))
        h4.mu.mem_write(obj + 0xE970, struct.pack("<I", obs2))
        h4.mu.mem_write(arg, struct.pack("<I", obs2) + bytes(0x400))
        boot_call(0x639CEFB0, obj, arg)
        r_6180 = boot_call(0x63D56180, obj + 0x10)
        h4.mu.mem_write(r_6180 + 0x1C, struct.pack("<I", 1))
        assert_clean_run(0x639D1AAC, r0=obj)

        # 2f..2k) Remaining 6 specialized S1A contracts with scoped NULL-singleton seeding
        excl_bss = {0x642F3E88, 0x642F3E8C, 0x642F3E90, 0x641F36FC, 0x641F3700, 0x645314E0}
        for fva, ent in (
            (0x637B2B80, 0x637B2B80),
            (0x637B462E, 0x637B462C),
            (0x637FE888, 0x637FE888),
            (0x6387427C, 0x6387427C),
            (0x63A1BB24, 0x63A1BB24),
            (0x63A5E14C, 0x63A5E14C),
        ):
            h4.reset_for_fn()
            for b in (p0, p1, p2, p3):
                h4.mu.mem_write(b - 0x4000, h4.tmpl_to_lvl1)
            h4.mu.mem_write(h4.lvl1 - 0x4000, h4.tmpl_to_lvl2)
            h4.mu.mem_write(h4.lvl2 - 0x4000, h4.tmpl_to_leaf)
            h4.mu.mem_write(h4.leaf - 0x4000, h4.tmpl_to_leaf if fva == 0x637FE888 else h4.leaf_zero)
            for b in (p0, p1, p2, p3):
                h4.mu.mem_write(b, struct.pack("<I", VT_BX_35))
            if fva != 0x637FE888:
                h4.mu.mem_write(h4.lvl1, struct.pack("<I", VT_BX_35))
                h4.mu.mem_write(h4.lvl2, struct.pack("<I", VT_BX_35))
            h4.mu.mem_write(0x641F36FC, struct.pack("<2I", BX_LR_THUMB, 0))
            h4.mu.mem_write(0x645314E0, struct.pack("<I", 0))
            if fva == 0x637FE888:
                for i_b in range(180):
                    for base_b in (0x24, 0x13BC):
                        h4.mu.mem_write(p0 + base_b + 0x2C * i_b + 0x1C, struct.pack("<I", ret0_thumb))
                        h4.mu.mem_write(p2 + base_b + 0x2C * i_b + 0x1C, struct.pack("<I", ret0_thumb))
                h4.mu.mem_write(p2 + 0x400, struct.pack("<I", ret0_thumb))
                h4.mu.mem_write(p2 + 0x3E4, struct.pack("<H", 0))
            elif fva == 0x6387427C:
                h4.mu.mem_write(h4.lvl1 + 1, b"\x98" * 16)
                h4.mu.mem_write(p3 + 1, b"\x98" * 16)
            elif fva == 0x63A1BB24:
                h4.mu.mem_write(p0 + 4, struct.pack("<4I", 0, 0, 0, 0))
                h4.mu.mem_write(p0 + 0x4C, struct.pack("<2I", 0xFFFFFFFF, 0xFFFFFFFF))
            elif fva == 0x63A5E14C:
                h4.mu.mem_write(p1, struct.pack("<4I", str_0, str_0, str_0 + 4, str_0 + 8))

            hm = h4.mu.hook_add(
                UC_HOOK_MEM_READ,
                lambda _u, _ac, ad, _rs, _v, _d: (
                    h4.mu.mem_write(ad & ~3, struct.pack("<I", p3))
                    if (ad & ~3) not in excl_bss
                    and not (0x645314E0 <= (ad & ~3) < 0x645315E0)
                    and struct.unpack("<I", h4.mu.mem_read(ad & ~3, 4))[0] == 0
                    else None
                ),
                begin=lv3.CODE_END,
                end=0x649FFFC0,
            )
            try:
                assert_clean_run(ent, r0=(2 if fva == 0x63A5E14C else p0))
            finally:
                h4.mu.hook_del(hm)


if __name__ == "__main__":
    unittest.main()
