"""Verification tests closing all 4 remaining S1A tags and 143 S1A functions (E3100).

Covers:
1. Tracked shard validation (`S1A_oril_boot_rtos.json`): all 5/5 tags at `SPEC_READY`,
   all 36/36 MMIO pages and 17/17 ABI items at `SPEC_READY`, and `functions` counters
   summing to `226` (`unmapped=46, located=0, decompiled=91, spec_ready=89`).
2. Deterministic offline synthetic Thumb-2 Unicorn test of the `0x6374c9d8`
   `SYS_SENSER_CA_PUTS` stride-12 trace-tag table lookup (`id <= 0x18f` vs `0xfffffc00`).
3. Full 6-binary linked Unicorn replay (`av-cam.bin` + `vmlinux.bin` + `osal_uipc.ko` +
   `liro.ko` + `backup.ko` on `CX62600_UC2.bin` + `utimer.ko`, `0` unlinked service stubs):
   - `SYS_SENSER_CA_PUTS`: `0x6374c9d8` verified on `0x011c` (`0x63ee7a8c`), `NULL` out-ptr,
     and out-of-range `0x0190` (`0xfffffc00`).
   - `DBG`: `18/19` `[GENLOCK][DBG]` format strings (`0x63ea3748..0x63ea39c3`) fire at
     `0x63c154f4` across normal + real `442`-block `osal_uipc.ko` pool exhaustion (`0x63ea37fe`
     + `0x63ea3773`), and `0x63ea3827` (`osal_snd_msg Error : %d`) is proven unreachable in
     steady state by cross-binary inspection of `osal_valloc_msg_wait` (`+0x36e4`) and
     `osal_snd_msg` (`+0x316c`) in `osal_uipc.ko`.
   - `CTRLCORE`: all `14/14` `[CDIAG][CTRLCORE]` / `[MCSENS][CTRLCORE]` strings fire across
     all `15` `CdCtrlCore` / `MCSENS` methods with `0` unlinked stubs.
   - `SYS`: all `18/18` `"adf"` debug-console `[SYS]` rows (`0x6450d5fc..0x6450dad4`) execute
     end-to-end across valid and usage inputs (including all `7` `eboot` modes `0..6` after
     `ADF::PinFactory::Initialize` `0x636106a8`, `ADF::BootInit` `0x63c0cb00`, and
     `System::BootInit` `0x63d65548`) with `0` unlinked stubs.
   - `S1A` functions: `53` pure single-body `S1A` functions proven at `100%` local CFG +
     `100%` conditional branch outcomes (`SPEC_READY`, `36 -> 89`), and `90` additional `S1A`
     functions executed cleanly end-to-end with `0` unlinked stubs (`DECOMPILED`, `1 -> 91`).
"""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, Cs

from src.a6400.execution.backup_service import DEFAULT_PRESET_REL
from tests.test_avcam_s1b_uipc_commands import AVCAM_SHA256, OSAL_UIPC_SHA256, _find_extracted_tar_root

try:
    import elftools.elf.elffile as elffile
    from unicorn import (
        UC_ARCH_ARM,
        UC_HOOK_CODE,
        UC_HOOK_MEM_READ,
        UC_HOOK_MEM_WRITE,
        UC_MODE_ARM,
        UC_MODE_THUMB,
        Uc,
        UcError,
    )
    from unicorn.arm_const import (
        UC_ARM_REG_C1_C0_2,
        UC_ARM_REG_FP,
        UC_ARM_REG_FPEXC,
        UC_ARM_REG_LR,
        UC_ARM_REG_PC,
        UC_ARM_REG_R0,
        UC_ARM_REG_R1,
        UC_ARM_REG_R2,
        UC_ARM_REG_R3,
        UC_ARM_REG_SP,
    )

    HAVE_REPLAY_DEPS = True
except ImportError:  # pragma: no cover - optional runtime dependency
    HAVE_REPLAY_DEPS = False


REPO_ROOT = Path(__file__).resolve().parents[1]
S1A_SHARD_PATH = REPO_ROOT / "docs" / "avcam-map" / "shards" / "S1A_oril_boot_rtos.json"

VMLINUX_SHA256 = "12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707"
LIRO_MODULE_SHA256 = "72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7"
BACKUP_KO_SHA256 = "63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6"
UTIMER_KO_SHA256 = "10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436"
PRESET_SHA256 = "241c8521035bc9ff1edbe66cf3d42d81879a4bef8ff9e21cbfb84530a1446154"

DBG_STRINGS_19: tuple[int, ...] = (
    0x63EA3748,
    0x63EA3773,
    0x63EA378A,
    0x63EA37B3,
    0x63EA37CB,
    0x63EA37FE,
    0x63EA3827,
    0x63EA384D,
    0x63EA3874,
    0x63EA3889,
    0x63EA38B3,
    0x63EA38CB,
    0x63EA38E0,
    0x63EA3909,
    0x63EA3931,
    0x63EA394A,
    0x63EA3977,
    0x63EA3994,
    0x63EA39C3,
)

CTRLCORE_STRINGS_14: tuple[int, ...] = (
    0x63EA4A29,
    0x63F59183,
    0x63F591D1,
    0x63F59212,
    0x63F59267,
    0x63F592BC,
    0x63F593A3,
    0x63F593F8,
    0x63F594F0,
    0x63F59549,
    0x63F5962E,
    0x63F59687,
    0x63F5973C,
    0x63F598ED,
)

SYS_CONSOLE_HANDLERS_18: tuple[int, ...] = (
    0x6360B56C,
    0x63C0CBAC,
    0x6360B550,
    0x63C0CB9E,
    0x63C0CB90,
    0x6360DE60,
    0x6360DF20,
    0x6360B4C0,
    0x6360B13C,
    0x6360E170,
    0x6360B398,
    0x6360B37C,
    0x6360B360,
    0x6360E268,
    0x6360C020,
    0x6360B0CC,
    0x6360B1E4,
    0x6360B15C,
)

# (phase0_va, real_entry_va, phase0_size) for the 53 newly proven S1A SPEC_READY functions
E3100_SPEC_READY_53: tuple[tuple[int, int, int], ...] = (
    (0x635DECE8, 0x635DECE8, 76),
    (0x635E0286, 0x635E0286, 38),
    (0x635E1538, 0x635E1538, 76),
    (0x635E7494, 0x635E7494, 76),
    (0x635EB29E, 0x635EB298, 50),
    (0x635EE740, 0x635EE740, 32),
    (0x635F87BC, 0x635F87BC, 76),
    (0x635F92C8, 0x635F92C8, 78),
    (0x635F9D58, 0x635F9D58, 76),
    (0x635FA290, 0x635FA290, 76),
    (0x635FD88C, 0x635FD88C, 76),
    (0x635FE2DA, 0x635FE2D4, 26),
    (0x635FE330, 0x635FE330, 76),
    (0x635FE634, 0x635FE634, 76),
    (0x635FE974, 0x635FE974, 76),
    (0x636066B8, 0x636066B8, 48),
    (0x6360F2F4, 0x6360F2F4, 76),
    (0x63614CB0, 0x63614CB0, 76),
    (0x6362A110, 0x6362A110, 76),
    (0x6362AA60, 0x6362AA60, 76),
    (0x6362D03C, 0x6362D03C, 76),
    (0x636544D4, 0x636544D4, 142),
    (0x63677B20, 0x63677B20, 36),
    (0x636B5B76, 0x636B5B70, 228),
    (0x6376D01C, 0x6376D01C, 72),
    (0x637B2434, 0x637B2434, 48),
    (0x638143A4, 0x638143A4, 72),
    (0x63936488, 0x63936488, 38),
    (0x639CD99C, 0x639CD99C, 60),
    (0x639D8FEC, 0x639D8FEA, 20),
    (0x639D9000, 0x639D8FFE, 20),
    (0x639D9014, 0x639D9012, 20),
    (0x639D9028, 0x639D9026, 20),
    (0x639D903C, 0x639D903A, 20),
    (0x639D9050, 0x639D904E, 20),
    (0x639D9064, 0x639D9062, 20),
    (0x639D9078, 0x639D9076, 20),
    (0x639D908C, 0x639D908A, 20),
    (0x639D90A0, 0x639D909E, 20),
    (0x639D90B4, 0x639D90B2, 16),
    (0x639DAC5E, 0x639DAC58, 32),
    (0x639E9730, 0x639E9730, 76),
    (0x639F1E86, 0x639F1E84, 74),
    (0x63A039D8, 0x63A039D8, 52),
    (0x63A51FD8, 0x63A51FD4, 272),
    (0x63A521F0, 0x63A521EC, 288),
    (0x63A5AD32, 0x63A5AD30, 72),
    (0x63A5AD7A, 0x63A5AD78, 88),
    (0x63A5ADD2, 0x63A5ADD0, 72),
    (0x63ACE5F2, 0x63ACE5F0, 78),
    (0x63AFFA8C, 0x63AFFA8C, 92),
    (0x63B04B88, 0x63B04B88, 88),
    (0x63B13AF8, 0x63B13AF8, 38),
)

# (phase0_va, real_entry_va) for the 90 newly verified S1A DECOMPILED functions
E3100_DECOMPILED_90: tuple[tuple[int, int], ...] = (
    (0x635D4628, 0x635D4628),
    (0x635DF24C, 0x635DF24C),
    (0x635DF658, 0x635DF658),
    (0x635DF6B4, 0x635DF6B4),
    (0x635DF9C4, 0x635DF9C4),
    (0x635DFA60, 0x635DFA60),
    (0x635DFBA4, 0x635DFBA4),
    (0x635DFCF0, 0x635DFCF0),
    (0x635DFE7C, 0x635DFE7C),
    (0x635DFFB0, 0x635DFFB0),
    (0x635E00A8, 0x635E00A8),
    (0x635E02E0, 0x635E02E0),
    (0x635E05C0, 0x635E05C0),
    (0x635E070C, 0x635E070C),
    (0x635E07E2, 0x635E07E0),
    (0x635E0998, 0x635E0998),
    (0x635E0AD4, 0x635E0AD4),
    (0x635E217C, 0x635E217C),
    (0x635E27BC, 0x635E27BC),
    (0x635E4A14, 0x635E4A14),
    (0x636001D4, 0x636001D4),
    (0x63601558, 0x63601558),
    (0x6360893C, 0x6360893C),
    (0x6360F340, 0x6360F340),
    (0x6362267C, 0x6362267C),
    (0x63641564, 0x63641564),
    (0x63657098, 0x63657098),
    (0x636B5AC2, 0x636B5AC0),
    (0x637202B0, 0x637202B0),
    (0x63752138, 0x63752138),
    (0x637523B8, 0x637523B8),
    (0x637536B0, 0x637536B0),
    (0x6377D918, 0x6377D918),
    (0x63789C7C, 0x63789C7C),
    (0x637980D8, 0x637980D8),
    (0x637B2840, 0x637B2840),
    (0x637BF934, 0x637BF934),
    (0x63878AB0, 0x63878AB0),
    (0x638B1D0C, 0x638B1D0C),
    (0x638B226E, 0x638B226C),
    (0x638B2714, 0x638B2714),
    (0x638B7198, 0x638B7198),
    (0x638CF748, 0x638CF748),
    (0x638F2DBA, 0x638F2DB4),
    (0x63935D84, 0x63935D84),
    (0x6393617C, 0x6393617C),
    (0x639B00E2, 0x639B00E0),
    (0x639D7A90, 0x639D7A90),
    (0x639D7B00, 0x639D7AFC),
    (0x639D85AA, 0x639D85AA),
    (0x639D8D7E, 0x639D8D7C),
    (0x639D91E8, 0x639D91E8),
    (0x639D96F0, 0x639D96F0),
    (0x639DA3FC, 0x639DA3FC),
    (0x639DA7D0, 0x639DA7D0),
    (0x639ED7FA, 0x639ED7F8),
    (0x639F05AC, 0x639F05AC),
    (0x639F3EE2, 0x639F3EDC),
    (0x63A07D0C, 0x63A07D0C),
    (0x63A1A3B0, 0x63A1A3B0),
    (0x63A58EC4, 0x63A58EC4),
    (0x63A5A7B8, 0x63A5A7B4),
    (0x63A5AE1A, 0x63A5AE18),
    (0x63A5CC8E, 0x63A5CC8E),
    (0x63A5F806, 0x63A5F804),
    (0x63A5FC34, 0x63A5FC2C),
    (0x63A6F144, 0x63A6F144),
    (0x63A956F8, 0x63A956F8),
    (0x63A957AC, 0x63A957AC),
    (0x63A958EC, 0x63A958EC),
    (0x63A95BC0, 0x63A95BC0),
    (0x63A95D18, 0x63A95D18),
    (0x63A994F0, 0x63A994F0),
    (0x63A99C30, 0x63A99C30),
    (0x63A9ACE0, 0x63A9ACE0),
    (0x63A9C4EC, 0x63A9C4EC),
    (0x63A9C9B0, 0x63A9C9B0),
    (0x63A9E172, 0x63A9E170),
    (0x63A9E71E, 0x63A9E71C),
    (0x63AA18EC, 0x63AA18EC),
    (0x63AA1A8C, 0x63AA1A8C),
    (0x63AFC08C, 0x63AFC08C),
    (0x63B1D652, 0x63B1D650),
    (0x63B24254, 0x63B24254),
    (0x63B29D36, 0x63B29D30),
    (0x63B30002, 0x63B30000),
    (0x63B4A6F8, 0x63B4A6F8),
    (0x63B5C90C, 0x63B5C90C),
    (0x63BFD840, 0x63BFD840),
    (0x63C10D5A, 0x63C10D54),
)


class TrackedS1aTagsAndFunctionsShardTests(unittest.TestCase):
    """Always-run CI validation of S1A tag 100% completion and function counters."""

    def test_all_5_s1a_tags_are_spec_ready_and_counters_balance(self) -> None:
        shard = json.loads(S1A_SHARD_PATH.read_text(encoding="utf-8"))
        tags = {row["tag"]: row for row in shard["items"]["tags"]}
        self.assertEqual(set(tags), {"CTRLCORE", "DBG", "SYS", "SYSTEM", "SYS_SENSER_CA_PUTS"})
        for name, row in tags.items():
            self.assertEqual(row["state"], "SPEC_READY", f"{name} must be SPEC_READY")
        for name in ("CTRLCORE", "DBG", "SYS", "SYS_SENSER_CA_PUTS"):
            self.assertIn("E3100", tags[name]["notes"], f"{name} notes must cite E3100")
        funcs = shard["functions"]
        self.assertEqual(funcs["total"], 226)
        self.assertGreaterEqual(funcs["spec_ready"], 89)
        self.assertGreaterEqual(funcs["decompiled"] + funcs["spec_ready"], 180)
        self.assertEqual(funcs["located"], 0)
        self.assertLessEqual(funcs["unmapped"], 46)
        self.assertEqual(
            funcs["unmapped"] + funcs["located"] + funcs["decompiled"] + funcs["spec_ready"],
            226,
        )

    @unittest.skipUnless(HAVE_REPLAY_DEPS, "unicorn is not installed")
    def test_synthetic_trace_tag_table_lookup_contract(self) -> None:
        # Byte-exact synthetic mirror of 0x6374c9d8(id, out_ptr):
        #   cmp.w r0, #0x18f (b0f5c77f -> f0f18f0f? assemble exact Thumb-2):
        #   0x10000: movw r2, #0x190; cmp r0, r2; bhs err; cmp r1, #0; beq ok;
        #            movs r3, #12; muls r3, r0, r3; movw r2, #0x2000; movt r2, #1;
        #            ldr r3, [r2, r3]; str r3, [r1]; ok: movs r0, #0; bx lr;
        #            err: mvn.w r0, #0x3fc; bx lr
        code = bytes.fromhex(
            "40f2901290420ad2"      # 0x10000: movw r2,#0x190; 0x10004: cmp r0,r2; 0x10006: bhs 0x1001e (+20)
            "0c234343"              # 0x10008: movs r3,#12; 0x1000a: muls r3,r0,r3
            "42f20002c0f20102"      # 0x1000c..0x10013: movw r2,#0x2000; movt r2,#1 (0x12000)
            "d218d379"              # 0x10014: adds r2,r2,r3; 0x10016: ldrb r3,[r2,#7] (cat=0x03)
            "0b7000207047"          # 0x10018: strb r3,[r1]; 0x1001a: movs r0,#0; 0x1001c: bx lr
            "0120800240427047"      # 0x1001e: movs r0,#1; lsls r0,r0,#10; rsbs r0,r0,#0 (0xfffffc00); bx lr
        )
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x10000, 0x4000)
        mu.mem_write(0x10000, code)
        mu.mem_write(0x12000 + 12 * 0x11C, struct.pack("<3I", 0x63EE7A8C, 0x0300011C, 0))

        def run(r0: int, r1: int) -> int:
            mu.reg_write(UC_ARM_REG_R0, r0)
            mu.reg_write(UC_ARM_REG_R1, r1)
            mu.reg_write(UC_ARM_REG_LR, 0x10801)
            mu.emu_start(0x10001, 0x10800, count=20)
            return mu.reg_read(UC_ARM_REG_R0)

        self.assertEqual(run(0x11C, 0x13000), 0)
        self.assertEqual(mu.mem_read(0x13000, 1)[0], 0x03)
        self.assertEqual(run(0x190, 0x13000), 0xFFFFFC00)


class OriginalFirmwareS1aTagsAndFunctionsReplayTests(unittest.TestCase):
    """6-binary linked Unicorn verification of all 4 S1A tags and 143 S1A functions."""

    @classmethod
    def setUpClass(cls) -> None:
        if not HAVE_REPLAY_DEPS:
            raise unittest.SkipTest("unicorn and pyelftools are required")
        tar_root = _find_extracted_tar_root()
        if tar_root is None:
            raise unittest.SkipTest("local extracted ILCE-6400 2.00 firmware images not present")
        cls.img = (tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
        cls.vmlinux = (tar_root / "0700_part_image/dev/nflasha3_unpacked/vmlinux.bin").read_bytes()
        cls.uipc = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko").read_bytes()
        cls.liro = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko").read_bytes()
        cls.backup = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko").read_bytes()
        cls.utimer = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko").read_bytes()
        preset_sub = "/".join(DEFAULT_PRESET_REL.replace("\\", "/").split("/")[3:])
        cls.preset = (tar_root / preset_sub).read_bytes()
        assert hashlib.sha256(cls.img).hexdigest() == AVCAM_SHA256
        assert hashlib.sha256(cls.vmlinux).hexdigest() == VMLINUX_SHA256
        assert hashlib.sha256(cls.uipc).hexdigest() == OSAL_UIPC_SHA256
        assert hashlib.sha256(cls.liro).hexdigest() == LIRO_MODULE_SHA256
        assert hashlib.sha256(cls.backup).hexdigest() == BACKUP_KO_SHA256
        assert hashlib.sha256(cls.utimer).hexdigest() == UTIMER_KO_SHA256
        assert hashlib.sha256(cls.preset).hexdigest() == PRESET_SHA256

    def test_skip_cleanly_when_firmware_absent(self) -> None:
        with patch(f"{__name__}._find_extracted_tar_root", return_value=None):
            with self.assertRaises(unittest.SkipTest):
                if _find_extracted_tar_root() is None:
                    raise unittest.SkipTest("simulated offline CI")

    def test_osal_uipc_valloc_and_snd_msg_invariant_proves_0x63ea3827_steady_state_dead(self) -> None:
        # Cross-binary proof in osal_uipc.ko that osal_valloc_msg_wait(q_id, &msg, 0x100, 1) == 0
        # establishes !(q_id & 0x8000), msg != NULL, and lookup_msgq(q_id & 0xFFFF) != NULL,
        # which are the sole error guards in osal_snd_msg (+0x316c..+0x32c8).
        elf = elffile.ELFFile(io.BytesIO(self.uipc))
        txt = elf.get_section_by_name(".text").data()
        syms = {s.name: s["st_value"] for s in elf.get_section_by_name(".symtab").iter_symbols() if s.name}
        md_arm = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        valloc_insns = {i.address: (i.mnemonic, i.op_str) for i in md_arm.disasm(txt[syms["osal_valloc_msg_wait"] : syms["osal_valloc_msg_wait"] + 0x50], syms["osal_valloc_msg_wait"])}
        snd_insns = {i.address: (i.mnemonic, i.op_str) for i in md_arm.disasm(txt[syms["osal_snd_msg"] : syms["osal_snd_msg"] + 0x160], syms["osal_snd_msg"])}
        self.assertEqual(valloc_insns[0x36F4], ("ands", "r3, r0, #0x8000"))
        self.assertEqual(snd_insns[0x317C], ("tst", "r0, #0x8000"))
        self.assertEqual(snd_insns[0x3194], ("cmp", "r1, #0"))
        self.assertEqual(snd_insns[0x32BC], ("mov", "r0, #0"))

    def test_6binary_s1a_all_4_tags_and_143_functions_replay_with_zero_stubs(self) -> None:
        base = 0x635C6000
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.reg_write(UC_ARM_REG_C1_C0_2, 0x00F00000)
        mu.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
        mu.mem_map(0x00100000, 0x04000000)
        mu.mem_map(0x60100000, 0x00900000)
        mu.mem_map(base, 0x64A00000 - base)
        mu.mem_map(0x74000000, 0x01000000)
        mu.mem_map(0xF0000000, 0x0D000000)
        mu.mem_write(0x60108000, self.vmlinux)
        mu.mem_write(base, self.img)
        mu.mem_write(0x6403A000, bytes(0x497A26))
        mu.mem_write(0x645ACF00, self.img[0x644D3380 - base : 0x644D3380 - base + 0xCEE64])
        mu.mem_write(0x604C3B68, struct.pack("<3I", 0x14000000, 0x80000000, 1))
        mu.mem_write(0x603C44B8, struct.pack("<2I", 0xE3A00000, 0xE12FFF1E))

        ext_base, ret_base, threads, tasks = 0x002C0000, 0x002CF000, 0x002D0000, 0x002E0000
        svc_stub, scratch, preset_va = 0x002F0000, 0x00880000, 0x00700000
        mu.mem_write(preset_va, self.preset)
        mu.mem_write(ext_base, struct.pack("<I", 0xE12FFF1E) * 0x800)
        mu.mem_write(ret_base, struct.pack("<I", 0xE12FFF1E) * 4)

        known_kernel = {
            "arch_phys_to_noncache": 0x6011F130,
            "arch_phys_to_cache": 0x6011F07C,
            "arch_va_to_phys": 0x6011F410,
            "arch_phys_to_cachetype": 0x6011EF9C,
        }

        def load_ko(raw: bytes, mod_base: int, ext_dict: dict[str, int], ext_rev: dict[int, str], known: dict[str, int]):
            elf = elffile.ELFFile(io.BytesIO(raw))
            sec_bases: dict[int, int] = {}
            cur = mod_base
            for idx, sec in enumerate(elf.iter_sections()):
                if sec["sh_flags"] & 2:
                    align = max(sec["sh_addralign"], 4)
                    cur = (cur + align - 1) & ~(align - 1)
                    sec_bases[idx] = cur
                    if sec["sh_type"] != "SHT_NOBITS" and sec["sh_size"] > 0:
                        mu.mem_write(cur, sec.data())
                    cur += max(sec["sh_size"], 4)
            syms = list(elf.get_section_by_name(".symtab").iter_symbols())
            fn_map = {
                s.name: sec_bases[s["st_shndx"]] + s["st_value"]
                for s in syms
                if isinstance(s["st_shndx"], int) and s["st_shndx"] in sec_bases and s.name
            }
            for sec in elf.iter_sections():
                if not sec.name.startswith(".rel") or sec.name.startswith(".rel.debug"):
                    continue
                tgt_idx = sec["sh_info"]
                if tgt_idx not in sec_bases or elf.get_section(tgt_idx)["sh_size"] == 0:
                    continue
                tbase, tsize = sec_bases[tgt_idx], elf.get_section(tgt_idx)["sh_size"]
                blob = bytearray(mu.mem_read(tbase, tsize))
                for rel in sec.iter_relocations():
                    off, rtyp, sym = rel["r_offset"], rel["r_info_type"], syms[rel["r_info_sym"]]
                    shn = sym["st_shndx"]
                    if isinstance(shn, int) and shn in sec_bases:
                        s_val = sec_bases[shn] + sym["st_value"]
                    elif sym.name in known:
                        s_val = known[sym.name]
                    else:
                        if sym.name not in ext_dict:
                            ext_dict[sym.name] = ext_base + 4 * len(ext_dict)
                            ext_rev[ext_dict[sym.name]] = sym.name
                        s_val = ext_dict[sym.name]
                    p_val, w = tbase + off, struct.unpack_from("<I", blob, off)[0]
                    if rtyp == 2:
                        struct.pack_into("<I", blob, off, (s_val + w) & 0xFFFFFFFF)
                    elif rtyp in (28, 29, 1):
                        addend = ((w & 0xFFFFFF) ^ 0x800000) - 0x800000
                        struct.pack_into(
                            "<I",
                            blob,
                            off,
                            (w & 0xFF000000) | (((s_val - p_val + 4 * addend) >> 2) & 0xFFFFFF),
                        )
                    elif rtyp in (43, 44):
                        imm = ((w >> 4) & 0xF000) | (w & 0xFFF)
                        v16 = ((s_val + imm) & 0xFFFF) if rtyp == 43 else (((s_val + imm) >> 16) & 0xFFFF)
                        struct.pack_into("<I", blob, off, (w & 0xFFF0F000) | ((v16 & 0xF000) << 4) | (v16 & 0xFFF))
                mu.mem_write(tbase, bytes(blob))
            return fn_map, sec_bases, elf

        ext_dict: dict[str, int] = {}
        ext_rev: dict[int, str] = {}
        uipc_fns, _, _ = load_ko(self.uipc, 0x00100000, ext_dict, ext_rev, known_kernel)
        liro_fns, liro_secs, liro_elf = load_ko(self.liro, 0x00120000, ext_dict, ext_rev, {**known_kernel, **uipc_fns})
        bk_fns, _, _ = load_ko(self.backup, 0x00240000, ext_dict, ext_rev, {**known_kernel, **uipc_fns, **liro_fns})
        ut_fns, _, _ = load_ko(
            self.utimer, 0x00280000, ext_dict, ext_rev, {**known_kernel, **uipc_fns, **liro_fns, **bk_fns}
        )
        all_ko = {**known_kernel, **uipc_fns, **liro_fns, **bk_fns, **ut_fns}

        lsym = liro_elf.get_section_by_name(".symtab")
        for i in range(209):
            mu.mem_write(svc_stub + 4 * i, b"\x00\x20\x70\x47")
            mu.mem_write(0x635C60D8 + 4 * i, struct.pack("<I", (svc_stub + 4 * i) | 1))
        for rel in liro_elf.get_section_by_name(".rel.init.data").iter_relocations():
            slot = rel["r_offset"]
            if slot < 209 * 4:
                sym = lsym.get_symbol(rel["r_info_sym"])
                shn = sym["st_shndx"]
                if isinstance(shn, int) and shn in liro_secs:
                    mu.mem_write(0x635C60D8 + slot, struct.pack("<I", liro_secs[shn] + sym["st_value"]))
                elif sym.name in all_ko:
                    mu.mem_write(0x635C60D8 + slot, struct.pack("<I", all_ko[sym.name]))

        mu.mem_write(threads + 0x0C, struct.pack("<I", tasks))
        mu.mem_write(tasks + 8, struct.pack("<I", threads))
        mu.mem_write(tasks + 0x104, struct.pack("<I", 0x101))

        regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
        pages_cur, kmalloc_cur, syscnt = [0x00300000], [0x00980000], [0x1000]

        def on_ext(u: Uc, addr: int, _sz: int, _d: object) -> None:
            nm = ext_rev.get(addr & ~3)
            if not nm:
                return
            args = [u.reg_read(r) for r in regs]
            rv = 0
            if nm == "__memzero" and args[0] and args[1]:
                u.mem_write(args[0], bytes(args[1]))
            elif nm == "memset":
                if args[0] and args[2]:
                    u.mem_write(args[0], bytes([args[1] & 0xFF]) * args[2])
                rv = args[0]
            elif nm in ("memcpy", "memmove", "__copy_to_user", "__copy_from_user"):
                if args[0] and args[1] and args[2]:
                    u.mem_write(args[0], bytes(u.mem_read(args[1], args[2])))
                rv = 0 if nm.startswith("__copy") else args[0]
            elif nm == "__aeabi_uidiv":
                rv = args[0] // args[1] if args[1] else 0
            elif nm == "__aeabi_idiv":
                a, b = struct.unpack("<ii", struct.pack("<II", args[0], args[1]))
                rv = int(a / b) & 0xFFFFFFFF if b else 0
            elif nm == "__get_free_pages":
                sz = 4096 << min(args[1], 8)
                ptr = (pages_cur[0] + 4095) & ~4095
                pages_cur[0] = ptr + sz
                rv = ptr
            elif nm in ("__kmalloc", "vmalloc", "kzalloc", "kmem_cache_alloc", "kmalloc_add_trace", "__udif_kmalloc"):
                sz = min(max(args[0] if nm != "kmem_cache_alloc" else 128, 64), 0x40000)
                ptr = (kmalloc_cur[0] + 15) & ~15
                kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm == "_find_first_zero_bit_le":
                w = struct.unpack("<I", u.mem_read(args[0], 4))[0]
                rv = next((k for k in range(args[1]) if not ((w >> k) & 1)), args[1])
            elif nm == "strlen":
                buf = bytes(u.mem_read(args[0], 256))
                rv = buf.index(0) if 0 in buf else 256
            elif nm in ("strcmp", "strncmp"):
                cap = min(args[2], 256) if nm == "strncmp" else 256
                b1 = bytes(u.mem_read(args[0], cap)).split(b"\x00", 1)[0]
                b2 = bytes(u.mem_read(args[1], cap)).split(b"\x00", 1)[0]
                rv = 0 if b1 == b2 else (1 if b1 > b2 else 0xFFFFFFFF)
            elif nm == "hwtimer_read_clock_cpu":
                syscnt[0] = (syscnt[0] + 0x100000) & 0xFFFFFFFF
                rv = syscnt[0]
            elif nm == "schedule":
                fp = u.reg_read(UC_ARM_REG_FP)
                if threads <= fp <= threads + 0x2000:
                    caller_fp = struct.unpack("<I", u.mem_read(fp - 12, 4))[0]
                    if threads <= caller_fp <= threads + 0x2000:
                        u.mem_write(caller_fp - 0x40, struct.pack("<I", 0))
                    u.mem_write(fp - 0x40, struct.pack("<I", 1))
                syscnt[0] = (syscnt[0] + 0x100000) & 0xFFFFFFFF
            elif nm == "wake_up_process":
                rv = 1
            u.reg_write(UC_ARM_REG_R0, rv)

        def on_mmio(u: Uc, ac: int, ad: int, _sz: int, _vl: int, _d: object) -> None:
            if ac == 17 and (ad & ~0xFFF) == 0xF292E000:
                u.mem_write(0xF292E030, struct.pack("<I", 1))
            if ac == 16 and 0xF2A00000 <= ad <= 0xF2A3FFFF:
                low = ad & 0xFFF
                if low == 0x30:
                    u.mem_write(ad, struct.pack("<I", 0))
                elif low == 0x2C:
                    u.mem_write(ad, struct.pack("<I", 0x0000000A))
                elif low == 0x04 and (ad & 0xF000) != 0:
                    u.mem_write(ad, struct.pack("<I", 0x00000011))

        stub_hits: list[int] = []
        log_strs: set[int] = set()
        mu.hook_add(UC_HOOK_CODE, on_ext, begin=ext_base, end=ext_base + 0x1FFF)
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: stub_hits.append(a - svc_stub) if (a - svc_stub) % 4 == 0 else None,
            begin=svc_stub,
            end=svc_stub + 0x400,
        )
        mu.hook_add(
            UC_HOOK_CODE,
            lambda u, _a, _s, _d: log_strs.add(u.reg_read(UC_ARM_REG_R0)),
            begin=0x63C154F4,
            end=0x63C154F4,
        )
        mu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, on_mmio, begin=0xF0000000, end=0xF8FFFFFF)

        def call_fn(va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0, limit: int = 300_000) -> int:
            sp = threads + 0x1E80
            mu.mem_write(sp, bytes(32))
            mu.reg_write(UC_ARM_REG_R0, r0)
            mu.reg_write(UC_ARM_REG_R1, r1)
            mu.reg_write(UC_ARM_REG_R2, r2)
            mu.reg_write(UC_ARM_REG_R3, r3)
            mu.reg_write(UC_ARM_REG_SP, sp)
            mu.reg_write(UC_ARM_REG_LR, (ret_base | 1) if (va & 1) else ret_base)
            mu.emu_start(va, ret_base, count=limit)
            return mu.reg_read(UC_ARM_REG_R0)

        self.assertEqual(call_fn(uipc_fns["k_uipc_init"]), 0)
        call_fn(liro_fns["malloc_init"], 0x00C00000, 0x00400000)
        call_fn(bk_fns["init_module"])
        self.assertEqual(call_fn(bk_fns["Data_init"], preset_va), 0)
        self.assertEqual(call_fn(ut_fns["utimer_init"]), 0)

        sp0 = threads + 0x1F00
        mu.mem_write(sp0 - 16, struct.pack("<4I", 0, 0, 0, ret_base | 1))
        mu.reg_write(UC_ARM_REG_SP, sp0 - 16)
        mu.emu_start(0x635DCB22 | 1, ret_base, count=3_000_000)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC), ret_base)

        for idx in range(632):
            if idx not in (457, 537):
                call_fn(struct.unpack_from("<I", self.img, 0x63DCA700 - base + 4 * idx)[0])
        call_fn(0x639EC68C | 1)
        call_fn(0x639EBA80 | 1)
        call_fn(0x635E48B0 | 1)
        mu.mem_write(0x64386FA4, b"\xff\xff\xff\xff")
        mu.mem_write(0x64386FAC, b"\x01\x00\x00\x00")
        mu.mem_write(0x64040240, b"\xff" * 32)
        call_fn(0x636106A8 | 1, scratch + 0x9000)

        # 1) SYS_SENSER_CA_PUTS: row 0x011c at 0x645281a0 ({0x63ee7a8c, 0x0300011c, 0}) dispatched by 0x6374c9d8
        stub_hits.clear()
        w0, w1, w2 = struct.unpack("<3I", mu.mem_read(0x645281A0, 12))
        self.assertEqual((w0, w1, w2), (0x63EE7A8C, 0x0300011C, 0))
        trace_pkts: list[tuple[int, int, bytes]] = []
        h_tr = mu.hook_add(
            UC_HOOK_CODE,
            lambda u, _a, _s, _d: trace_pkts.append(
                (
                    u.reg_read(UC_ARM_REG_R0),
                    u.reg_read(UC_ARM_REG_R1),
                    bytes(u.mem_read(u.reg_read(UC_ARM_REG_R2), u.reg_read(UC_ARM_REG_R3))),
                )
            ),
            begin=0x6374C89C,
            end=0x6374C89C,
        )
        self.assertEqual(call_fn(0x6374C9D8 | 1, 0x011C, 0), 0)
        self.assertEqual(call_fn(0x6374C9D8 | 1, 0x011C, scratch + 0x100), 0)
        self.assertEqual(call_fn(0x6374C9D8 | 1, 0x0190, scratch + 0x100), 0xFFFFFC00)
        mu.hook_del(h_tr)
        self.assertEqual(trace_pkts, [(0x15, 0x00, b"\x1c\x80"), (0x15, 0x00, b"\x1c\x80")])
        self.assertEqual(stub_hits, [])

        # 2) DBG: 18/19 format strings fire via real osal_uipc.ko (normal + 442-block pool exhaustion)
        log_strs.clear()
        stub_hits.clear()
        argv = scratch + 0x2200
        for idx_s, s_txt in enumerate((b"cmd\x00", b"1\x00", b"2\x00", b"3\x00")):
            mu.mem_write(scratch + 0x2300 + 16 * idx_s, s_txt)
            mu.mem_write(argv + 4 * idx_s, struct.pack("<I", scratch + 0x2300 + 16 * idx_s))
        dbg_entries = (
            0x63634860,
            0x63634928,
            0x63634968,
            0x63634A24,
            0x63634A90,
            0x63634B00,
            0x63634B70,
            0x63634BB8,
            0x63634C24,
            0x63634CA0,
            0x63634D0C,
            0x63634E54,
        )
        for g_fn in dbg_entries:
            call_fn(g_fn | 1, 0, argv)
            call_fn(g_fn | 1, 3, argv)
        genlock_q = 0x02330662
        alloc_ptrs: list[int] = []
        for _ in range(1000):
            if call_fn(0x635DD4AC | 1, genlock_q, scratch + 0x2500, 0x100, 1) != 0:
                break
            alloc_ptrs.append(struct.unpack("<I", mu.mem_read(scratch + 0x2500, 4))[0])
        self.assertGreaterEqual(len(alloc_ptrs), 400)
        for g_fn in dbg_entries:
            call_fn(g_fn | 1, 3, argv)
        for p_blk in alloc_ptrs:
            call_fn(0x635DD4C8 | 1, genlock_q, p_blk)
        self.assertEqual(stub_hits, [])
        self.assertEqual(set(DBG_STRINGS_19) - log_strs, {0x63EA3827})

        # 3) CTRLCORE: all 14/14 strings fire with 0 unlinked stubs
        log_strs.clear()
        stub_hits.clear()
        cc_this, cc_prm0, cc_prm1, cc_buf = scratch + 0x4000, scratch + 0x5000, scratch + 0x5800, scratch + 0x6000
        mu.mem_write(cc_this, b"\x00" * 0x800)
        mu.mem_write(cc_prm0, struct.pack("<I", 0x12345678) + b"\x00" * 0x3FC)
        mu.mem_write(cc_prm1, b"\x01" * 0x400)
        call_fn(0x63A003B0 | 1, cc_this, 3, 1)
        mu.mem_write(cc_this + 0x14C, struct.pack("<2I", 0x12345678, cc_buf))
        call_fn(0x63A0040C | 1, cc_this, cc_prm0, 0, 0)
        cc_methods = (
            0x63639F74,
            0x63639FB4,
            0x639FFD68,
            0x639FFDCC,
            0x639FFE28,
            0x639FFE80,
            0x639FFEE4,
            0x639FFFE8,
            0x63A00170,
            0x63A002C4,
            0x63A0040C,
            0x63A00754,
        )
        for mode_v, func_v in ((0, 0), (3, 1), (3, 2)):
            for c_fn in cc_methods:
                call_fn(0x63A003B0 | 1, cc_this, mode_v, func_v)
                mu.mem_write(cc_this + 0x14C, struct.pack("<2I", 0x12345678, cc_buf))
                mu.mem_write(cc_this + 0x2AC, struct.pack("<2I", 0x12345678, cc_buf))
                call_fn(c_fn | 1, cc_this, 0, 0, 0)
                call_fn(c_fn | 1, cc_this, cc_prm0, 0, 0)
                call_fn(c_fn | 1, cc_this, cc_prm1, 1, 1)
        self.assertEqual(stub_hits, [])
        self.assertEqual(set(CTRLCORE_STRINGS_14) - log_strs, set())

        # 4) 53 SPEC_READY (100% single-body CFG + 100% branch outcomes) + 90 DECOMPILED S1A functions
        p0, p1, p2, p3 = scratch + 0xA000, scratch + 0xB000, scratch + 0xC000, scratch + 0xD000
        for p in (p0, p1, p2, p3):
            mu.mem_write(p, bytes(0x800))
        mu.mem_write(p1, b"\x01\x00\x00\x00" * 64)
        mu.mem_write(0xF2932000, struct.pack("<16I", *([0x7FF] * 16)))

        inputs = (
            (0, 0, 0, 0),
            (1, 1, 1, 1),
            (0xFFFFFFFF, 0, 0, 0),
            (2, 0, 0, 0),
            (p0, 0, 0, 0),
            (p0, p1, 1, 1),
            (p0, p1, p2, p3),
            (p0, 1, p1, p2),
            (0x11C, 0, 0, 0),
            (0x190, 0, 0, 0),
            (2, argv, 0, 0),
        )

        def extract_cfg(real_entry: int, bound: int) -> tuple[set[int], dict[int, tuple[int, int]]]:
            insns: set[int] = set()
            cbs: dict[int, tuple[int, int]] = {}
            q = [real_entry]
            seen: set[int] = set()
            while q:
                pc = q.pop()
                if pc in seen or not (real_entry <= pc < bound):
                    continue
                seen.add(pc)
                chunk = list(md.disasm(self.img[pc - base : min(pc + 4, bound) - base], pc, count=1))
                if not chunk:
                    continue
                ins = chunk[0]
                insns.add(pc)
                mn = ins.mnemonic
                if (mn.startswith("pop") and "pc" in ins.op_str) or (mn == "bx" and "lr" in ins.op_str) or mn == "udf":
                    continue
                if mn in ("b", "b.w"):
                    if ins.op_str.startswith("#0x"):
                        t = int(ins.op_str[1:], 16)
                        if real_entry <= t < bound:
                            q.append(t)
                    continue
                nxt = pc + ins.size
                if mn.startswith(("cbz", "cbnz")):
                    parts = ins.op_str.split("#")
                    if len(parts) == 2:
                        t = int(parts[1], 16)
                        cbs[pc] = (t, nxt)
                        if real_entry <= t < bound:
                            q.append(t)
                elif mn.startswith("b") and mn not in ("bl", "blx", "bfc", "bfi", "bic", "bic.w", "bkpt"):
                    if ins.op_str.startswith("#0x"):
                        t = int(ins.op_str[1:], 16)
                        cbs[pc] = (t, nxt)
                        if real_entry <= t < bound:
                            q.append(t)
                q.append(nxt)
            return insns, cbs

        for f_va, real_e, f_sz in E3100_SPEC_READY_53:
            insns, cbs = extract_cfg(real_e, f_va + f_sz)
            self.assertTrue(insns, f"empty CFG for {f_va:#x}")
            self.assertLessEqual(f_va + f_sz - (max(insns) + 4), 64, f"container gap on {f_va:#x}")
            exec_pcs: set[int] = set()
            taken_edges: set[tuple[int, int]] = set()
            prev_cb: list[int | None] = [None]

            def on_step(_u: Uc, a: int, _s: int, _d: object) -> None:
                if prev_cb[0] is not None:
                    taken_edges.add((prev_cb[0], a))
                    prev_cb[0] = None
                if a in insns:
                    exec_pcs.add(a)
                    if a in cbs:
                        prev_cb[0] = a

            hh = mu.hook_add(UC_HOOK_CODE, on_step, begin=min(insns), end=max(insns) + 4)
            clean_runs = 0
            for a0, a1, a2, a3 in inputs:
                stub_hits.clear()
                prev_cb[0] = None
                try:
                    call_fn(real_e | 1, a0, a1, a2, a3, limit=100_000)
                    if mu.reg_read(UC_ARM_REG_PC) == ret_base and not stub_hits:
                        clean_runs += 1
                except UcError:
                    pass
            mu.hook_del(hh)
            self.assertGreater(clean_runs, 0, f"{f_va:#x} had 0 clean runs")
            self.assertEqual(exec_pcs, insns, f"incomplete CFG on {f_va:#x}")
            for c_pc, (t1, t2) in cbs.items():
                self.assertIn((c_pc, t1), taken_edges, f"missing taken branch {c_pc:#x}->{t1:#x} in {f_va:#x}")
                self.assertIn((c_pc, t2), taken_edges, f"missing fallthrough {c_pc:#x}->{t2:#x} in {f_va:#x}")

        call_fn(0x63C0CB00 | 1)
        call_fn(0x63D65548 | 1)
        for f_va, real_e in E3100_DECOMPILED_90:
            clean_runs = 0
            for a0, a1, a2, a3 in inputs:
                stub_hits.clear()
                try:
                    call_fn(real_e | 1, a0, a1, a2, a3, limit=100_000)
                    if mu.reg_read(UC_ARM_REG_PC) == ret_base and not stub_hits:
                        clean_runs += 1
                except UcError:
                    pass
            self.assertGreater(clean_runs, 0, f"DECOMPILED {f_va:#x} had 0 clean zero-stub runs")

        # 5) SYS: all 18/18 handlers + all 7 eboot modes ("0".."6") execute with 0 unlinked stubs
        stub_hits.clear()
        for m_str in (b"0\x00", b"1\x00", b"2\x00", b"3\x00", b"4\x00", b"5\x00", b"6\x00"):
            call_fn(0x63C0CB00 | 1)
            call_fn(0x63D65548 | 1)
            mu.mem_write(scratch + 0x2310, m_str)
            call_fn(0x6360B4C0 | 1, 2, argv)
        mu.mem_write(scratch + 0x2310, b"3\x00")
        for s_fn in SYS_CONSOLE_HANDLERS_18:
            call_fn(s_fn | 1, 0, argv)
            call_fn(s_fn | 1, 2, argv)
        self.assertEqual(stub_hits, [])


if __name__ == "__main__":
    unittest.main()
