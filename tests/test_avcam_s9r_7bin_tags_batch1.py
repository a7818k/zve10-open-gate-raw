"""7-binary linked Unicorn closure of 49 non-Slot-3/4 S9R tags (E7044).

Proves via whole-image Thumb-2 PIC + SQLite + .data string-table census and
order-independent (ascending and descending) 7-binary linked Unicorn execution
(av-cam.bin 90d515cf + vmlinux.bin + osal_uipc.ko + liro.ko + backup.ko +
utimer.ko + dmm.ko + DmmConfig.bin) using exclusively unmodified code-pointer
tables in relocated av-cam.bin .data (0x644e59f0..0x6452be6c), zero synthesized
callee returns (stub_hits == []), and AAPCS r4..r11 preservation that all 104
unique consumer functions across 49 non-Slot-3/4 S9R tags (233 indexed strings)
execute cleanly end-to-end.
"""

from __future__ import annotations

import bisect
import json
from pathlib import Path
import sqlite3
import struct
import unittest

from unicorn import UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_ALL, Uc
from unicorn.arm_const import (
    UC_ARM_REG_C13_C0_3,
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_SP,
)

from tests.test_avcam_s2d_seven_binary_tags_and_contracts import SCRATCH
from tools.research import avcam_s9r_tag_v2_specs as tv2

AVCAM_BASE = 0x635C6000
REPO_ROOT = Path(__file__).resolve().parents[1]
SHARD_PATH = REPO_ROOT / "docs" / "avcam-map" / "shards" / "S9R_residue.json"
EVIDENCE_PATH = REPO_ROOT / "docs" / "evidence" / "7044-avcam-s9r-7bin-tags-batch1.md"

CS_REGS: tuple[int, ...] = (
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
)

# Verbatim 60-byte instruction slice from av-cam.bin (90d515cf...) at VA 0x6360c8e8..0x6360c924 ([OUT] CLI handler):
OUT_0X6360C8E8_HEX = (
    "70b504460c480e46784408f2fff5022c08dd7068a9f096f685b2b068a9f092f6"
    "84b201e0012400252846fff7bffe2046fff7bcfe002070bd9a4f8800"
)

S9R_7BIN_TAGS_BATCH1: tuple[str, ...] = (
    "AG",
    "APL_ADDR",
    "APL_ESR",
    "APL_PARM",
    "APL_REF",
    "APL_SIZE",
    "APL_TAR",
    "APL_UPDT",
    "BR",
    "C",
    "CAMSIG",
    "CORE0",
    "CORE1",
    "DATA",
    "DST",
    "DispImageProtector",
    "INIT",
    "MCSENS",
    "MSGIF",
    "Main",
    "N",
    "OUT",
    "OVERINF",
    "OVERMOD",
    "PANELEVF",
    "PanoramaSweepStart",
    "S",
    "SAN",
    "SIG_STL",
    "SND",
    "ScanlessDisabled",
    "SetZpdPreOutParams",
    "Setter",
    "Snd",
    "SndMPR",
    "Start",
    "StitchInterrupt",
    "Sub",
    "T4.5",
    "allocOutputArea",
    "c",
    "h",
    "it",
    "judge_start",
    "lt",
    "on_off",
    "panoramaSRotateLeftStitchImage",
    "pid",
    "tcub",
)

UNMODIFIED_DATA_TABLES_E7044: tuple[int, ...] = (
    0x644E59F0,
    0x644E6370,
    0x644F1830,
    0x644F9A20,
    0x6450D1A8,
    0x6450D1C0,
    0x6450D1D8,
    0x6450D1F0,
    0x6450D208,
    0x6450D220,
    0x6450D238,
    0x6450D250,
    0x6450D268,
    0x6450D280,
    0x6450D298,
    0x6450D748,
    0x6450D904,
    0x6450D958,
    0x6450D994,
    0x6450D9B8,
    0x6450D9E8,
    0x6450DA60,
    0x6450DA90,
    0x6450DAB4,
    0x6452039C,
    0x645203A8,
    0x645203B4,
    0x645203C0,
    0x645203CC,
    0x645203D8,
    0x645203E4,
    0x645203F0,
    0x645203FC,
    0x64520408,
    0x6452BE6C,
)

# Order-independent (entry_delta, vt_data, tail_mode, arg_idx) recipes for all
# 104 unique consumer functions across the 49 S9R tags.
S9R_7BIN_BATCH1_RECIPES: dict[int, tuple[int, int, int, int]] = {
    0x635CB240: (0, 0, 0, 0),
    0x635D4628: (0, 0, 0, 0),
    0x63608AE0: (0, 0, 0, 0),
    0x63608C98: (0, 0x644E59F0, 0, 0),
    0x6360A2E4: (0, 0, 0, 0),
    0x6360A3FE: (-2, 0, 0, 0),
    0x6360C358: (0, 0x6450D904, 0, 0),
    0x6360C440: (0, 0x6450D748, 0, 0),
    0x6360C4C0: (0, 0x6450D958, 0, 0),
    0x6360C568: (0, 0x6450D994, 0, 0),
    0x6360C5F8: (0, 0x6450D9B8, 0, 0),
    0x6360C838: (0, 0x6450D1F0, 0, 0),
    0x6360C89C: (0, 0x6450D1D8, 0, 0),
    0x6360C8E8: (0, 0x6450D1C0, 0, 0),
    0x6360C924: (0, 0x6450D1A8, 0, 0),
    0x6360C9A4: (0, 0x6450D208, 0, 0),
    0x6360CA24: (0, 0x6450D220, 0, 0),
    0x6360CAA4: (0, 0x6450D238, 0, 0),
    0x6360CB20: (0, 0x6450D250, 0, 0),
    0x6360CBA0: (0, 0x6450D268, 0, 0),
    0x6360CC20: (0, 0x6450D280, 0, 0),
    0x6360CCA0: (0, 0x6450D298, 0, 0),
    0x6360D9F0: (0, 0x6450DA60, 0, 0),
    0x6360DAE8: (0, 0x6450DA90, 0, 0),
    0x6360DB90: (0, 0x6450DAB4, 0, 0),
    0x6360DC34: (0, 0x6450D9E8, 0, 0),
    0x6360DFC4: (0, 0, 0, 0),
    0x63639050: (0, 0, 0, 0),
    0x63639F74: (0, 0, 0, 0),
    0x63639FB4: (0, 0, 0, 0),
    0x6363A50A: (-6, 0, 0, 0),
    0x6363A552: (-6, 0, 0, 0),
    0x63642FDC: (0, 0, 0, 0),
    0x6366B258: (0, 0, 1, 0),
    0x6367AE68: (0, 0, 1, 0),
    0x636D62EE: (-2, 0x64520408, 0, 0),
    0x636D637E: (-2, 0x645203FC, 0, 0),
    0x636D640A: (-2, 0x645203F0, 0, 0),
    0x636D64DA: (-2, 0x645203E4, 0, 0),
    0x636D658E: (-2, 0x645203D8, 0, 0),
    0x636D6646: (-2, 0x645203CC, 0, 0),
    0x636D66FA: (-2, 0x645203C0, 0, 0),
    0x636D67AE: (-2, 0x645203B4, 0, 0),
    0x636D6806: (-2, 0x645203A8, 0, 0),
    0x636D6852: (-2, 0x6452039C, 0, 0),
    0x636EDC64: (0, 0x644E6370, 0, 0),
    0x636EDD1C: (0, 0x644E6370, 0, 0),
    0x636EDDD4: (0, 0x644E6370, 0, 0),
    0x636EDE8C: (0, 0x644E6370, 0, 0),
    0x636EE2E0: (0, 0x644E6370, 0, 0),
    0x636EE350: (0, 0x644E6370, 0, 0),
    0x636EE3EC: (0, 0x644E6370, 0, 0),
    0x636F05F6: (-2, 0x644F1830, 0, 0),
    0x636F062A: (-2, 0x644F1830, 0, 0),
    0x636F065E: (-2, 0x644F1830, 0, 0),
    0x636F0692: (-2, 0x644F1830, 0, 0),
    0x636F06C4: (0, 0x644F1830, 0, 0),
    0x636F06FC: (0, 0x644F1830, 0, 0),
    0x636F0736: (-2, 0x644F1830, 0, 0),
    0x636F076A: (-2, 0x644F1830, 0, 0),
    0x637525D8: (0, 0, 0, 0),
    0x63752768: (0, 0, 0, 1),
    0x6375286E: (-6, 0, 0, 2),
    0x637529FC: (-4, 0, 0, 4),
    0x63752B4E: (-2, 0, 0, 1),
    0x63752BE0: (0, 0, 0, 1),
    0x63752CB8: (0, 0, 0, 1),
    0x63752DBC: (0, 0, 0, 1),
    0x63752E28: (0, 0, 0, 1),
    0x637534CC: (0, 0, 0, 0),
    0x637536B0: (0, 0, 0, 0),
    0x63753948: (0, 0, 0, 0),
    0x63754E34: (0, 0, 0, 0),
    0x63759FE0: (0, 0x644F9A20, 0, 0),
    0x6375F020: (0, 0, 0, 0),
    0x6375F04C: (0, 0, 0, 3),
    0x63762348: (0, 0, 0, 0),
    0x63765760: (0, 0, 0, 0),
    0x637662FC: (0, 0x6452BE6C, 0, 0),
    0x63766760: (0, 0, 0, 0),
    0x6377E866: (-6, 0, 0, 0),
    0x6377EAD4: (0, 0, 0, 0),
    0x63831254: (0, 0, 0, 0),
    0x63845820: (0, 0, 0, 0),
    0x6384706C: (0, 0, 0, 0),
    0x638A62F0: (0, 0, 0, 3),
    0x638A70BC: (0, 0, 0, 0),
    0x638A7194: (0, 0, 0, 1),
    0x638BABC0: (0, 0, 0, 0),
    0x638BB9C8: (0, 0, 0, 0),
    0x638BD9D0: (0, 0, 0, 5),
    0x638F3F2C: (0, 0, 0, 0),
    0x638F54F6: (-6, 0, 0, 0),
    0x638F558E: (-6, 0, 0, 0),
    0x638F55C6: (-6, 0, 0, 0),
    0x638F5602: (-6, 0, 0, 0),
    0x638F565E: (-6, 0, 0, 0),
    0x638F56AE: (-6, 0, 0, 0),
    0x638F56EE: (-6, 0, 0, 0),
    0x638F572A: (-6, 0, 0, 0),
    0x638F5766: (-6, 0, 0, 0),
    0x638F57B6: (-6, 0, 0, 0),
    0x638F5812: (-2, 0, 0, 0),
    0x638F5858: (0, 0, 0, 0),
}


def _find_sqlite_db() -> Path | None:
    import os
    import subprocess

    candidates: list[Path] = []
    env_db = os.environ.get("AVCAM_SQLITE_DB")
    if env_db:
        candidates.append(Path(env_db))
    candidates.append(REPO_ROOT / "artifacts" / "analysis" / "avcam-map" / "avcam_map.sqlite")
    try:
        common_git = subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "--git-common-dir"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        if common_git:
            common_root = (REPO_ROOT / common_git).resolve().parent
            candidates.append(common_root / "artifacts" / "analysis" / "avcam-map" / "avcam_map.sqlite")
    except (OSError, subprocess.SubprocessError):
        pass
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


class TestAvcamS9r7BinTagsBatch1(unittest.TestCase):
    """Offline cleanroom + 7-binary order-independent Unicorn verification for E7044."""

    def test_s9r_49_tags_shard_state_and_evidence_doc(self) -> None:
        self.assertEqual(len(S9R_7BIN_TAGS_BATCH1), 49)
        self.assertEqual(len(S9R_7BIN_BATCH1_RECIPES), 104)
        self.assertTrue(
            all(not (0x63900000 <= va < 0x63C40000) for va in S9R_7BIN_BATCH1_RECIPES),
            "Expected zero consumer functions inside Slot 3 or Slot 4 fallback bands",
        )
        self.assertTrue(EVIDENCE_PATH.is_file(), f"Missing {EVIDENCE_PATH}")
        ev_text = EVIDENCE_PATH.read_text(encoding="utf-8")
        self.assertIn(
            "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e",
            ev_text,
        )
        self.assertIn("0x637529fc", ev_text)
        self.assertIn("0x6360c8e8", ev_text)

        shard = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
        tag_by_name = {row["tag"]: row for row in shard["items"]["tags"]}
        for tg in S9R_7BIN_TAGS_BATCH1:
            self.assertEqual(tag_by_name[tg]["state"], "SPEC_READY", f"{tg} not SPEC_READY")
            self.assertIn("E7044", tag_by_name[tg]["notes"], f"{tg} missing E7044 citation")

    def test_constructed_out_0x6360c8e8_both_argc_branches(self) -> None:
        """Offline CI byte-exact check of 0x6360c8e8..0x6360c924 ([OUT] CLI handler, both argc branches)."""
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x6360C000, 0x2000, UC_PROT_ALL)
        mu.mem_map(0x63AB6000, 0x2000, UC_PROT_ALL)
        mu.mem_map(0x63C15000, 0x2000, UC_PROT_ALL)
        mu.mem_map(0x01F18000, 0x4000, UC_PROT_ALL)
        mu.mem_write(0x6360C8E8, bytes.fromhex(OUT_0X6360C8E8_HEX))
        # Logger sink 0x63c154f4 -> movs r0, #0; bx lr
        mu.mem_write(0x63C154F4, bytes.fromhex("00207047"))
        # atoi helper 0x63ab662c -> ldrh r0, [r0]; bx lr (reads 16-bit parsed value at string ptr)
        mu.mem_write(0x63AB662C, bytes.fromhex("00887047"))
        # Output sink 0x6360c694 appends r0 to ring at [0x01f19300]:
        # ldr r1, [pc, #8]; ldr r2, [r1]; adds r3, r2, #4; str r3, [r1]; str r0, [r2]; bx lr
        mu.mem_write(
            0x6360C694,
            bytes.fromhex("02490a68131d0b6010607047") + struct.pack("<I", 0x01F19300),
        )

        # Branch A: argc <= 2 -> emits default pair (0, 1) and returns 0
        mu.mem_write(0x01F19300, struct.pack("<I", 0x01F19304))
        mu.reg_write(UC_ARM_REG_R0, 2)
        mu.reg_write(UC_ARM_REG_R1, 0x01F19100)
        mu.reg_write(UC_ARM_REG_SP, 0x01F19F00)
        mu.reg_write(UC_ARM_REG_LR, 0x01F18100 | 1)
        mu.emu_start(0x6360C8E8 | 1, 0x01F18100, count=64)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)
        self.assertEqual(
            struct.unpack("<2I", bytes(mu.mem_read(0x01F19304, 8))),
            (0, 1),
        )

        # Branch B: argc == 3 -> parses argv[1]=0x1234, argv[2]=0x5678, emits (0x1234, 0x5678), returns 0
        mu.mem_write(0x01F19300, struct.pack("<I", 0x01F19304))
        mu.mem_write(0x01F19200, struct.pack("<HH", 0x1234, 0x5678))
        mu.mem_write(0x01F19100, struct.pack("<3I", 0, 0x01F19200, 0x01F19202))
        mu.reg_write(UC_ARM_REG_R0, 3)
        mu.reg_write(UC_ARM_REG_R1, 0x01F19100)
        mu.reg_write(UC_ARM_REG_SP, 0x01F19F00)
        mu.reg_write(UC_ARM_REG_LR, 0x01F18100 | 1)
        mu.emu_start(0x6360C8E8 | 1, 0x01F18100, count=64)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)
        self.assertEqual(
            struct.unpack("<2I", bytes(mu.mem_read(0x01F19304, 8))),
            (0x1234, 0x5678),
        )

    def test_s9r_49_tags_and_104_functions_seven_binary_order_independent(self) -> None:
        from tests.test_avcam_s2d_seven_binary_tags_and_contracts import (
            TestAvcamS2dSevenBinaryTagsAndContracts,
        )

        helper = TestAvcamS2dSevenBinaryTagsAndContracts(
            "test_s2d_ratecontrol_rcvmpr_seg_and_45_functions_zero_stubs"
        )
        try:
            TestAvcamS2dSevenBinaryTagsAndContracts.setUpClass()
        except unittest.SkipTest as exc:
            self.skipTest(str(exc))

        img = helper.img
        db_path = _find_sqlite_db()
        if db_path is not None:
            con = sqlite3.connect(str(db_path))
            try:
                f_starts = [row[0] for row in con.execute("SELECT va FROM function ORDER BY va")]
                tag_str_map = {
                    tg: {
                        va
                        for (va,) in con.execute(
                            "SELECT string_va FROM string_tag WHERE tag = ?", (tg,)
                        )
                    }
                    for tg in S9R_7BIN_TAGS_BATCH1
                }
                all_svas = set().union(*tag_str_map.values())
                self.assertEqual(sum(len(v) for v in tag_str_map.values()), 233)
                str_to_fns: dict[int, set[int]] = {v: set() for v in all_svas}
                for fva, sva in con.execute("SELECT function_va, string_va FROM string_ref"):
                    if sva in str_to_fns:
                        str_to_fns[sva].add(fva)
            finally:
                con.close()

            pending: dict[int, tuple[int, int]] = {}
            off = 0
            code_limit = (0x63DD6000 - AVCAM_BASE) - 4
            while off < code_limit:
                va = AVCAM_BASE + off
                hw0 = struct.unpack_from("<H", img, off)[0]
                if (hw0 & 0xF800) == 0x4800:
                    rt = (hw0 >> 8) & 7
                    pool_va = ((va + 4) & ~3) + (hw0 & 0xFF) * 4
                    if AVCAM_BASE <= pool_va <= AVCAM_BASE + len(img) - 4:
                        pending[rt] = (va, struct.unpack_from("<I", img, pool_va - AVCAM_BASE)[0])
                    off += 2
                    continue
                if hw0 in (0xF8DF, 0xF85F):
                    hw1 = struct.unpack_from("<H", img, off + 2)[0]
                    rt = (hw1 >> 12) & 0xF
                    imm = (hw1 & 0xFFF) if (hw0 & 0x0080) else -(hw1 & 0xFFF)
                    pool_va = ((va + 4) & ~3) + imm
                    if AVCAM_BASE <= pool_va <= AVCAM_BASE + len(img) - 4:
                        pending[rt] = (va, struct.unpack_from("<I", img, pool_va - AVCAM_BASE)[0])
                    off += 4
                    continue
                if (hw0 & 0xFF78) == 0x4478:
                    rd = ((hw0 >> 4) & 8) | (hw0 & 7)
                    if rd in pending:
                        ldr_va, pval = pending[rd]
                        if va - ldr_va <= 1024:
                            val = (pval + va + 4) & 0xFFFFFFFF
                            if val in str_to_fns:
                                str_to_fns[val].add(f_starts[bisect.bisect_right(f_starts, va) - 1])
                    off += 2
                    continue
                off += 4 if ((hw0 & 0xE000) == 0xE000 and (hw0 & 0x1800) != 0) else 2

            tbl_refs = tv2.resolve_data_table_consumers(img, f_starts, all_svas, set())
            for sva, refs in tbl_refs.items():
                for fva, _site, _via in refs:
                    str_to_fns[sva].add(fva)

            for tg, svas in tag_str_map.items():
                self.assertTrue(all(str_to_fns[v] for v in svas), f"Unreferenced string in {tg}")
            discovered = set().union(*(str_to_fns[v] for v in all_svas))
            self.assertEqual(discovered, set(S9R_7BIN_BATCH1_RECIPES))

        mu, _call_fn, _uipc_fns, stub_hits, _, _ = helper._build_seven_binary_vm()

        for vt in UNMODIFIED_DATA_TABLES_E7044:
            self.assertTrue(0x64400000 <= vt < 0x645ACE98, f"0x{vt:08x} outside .data")
            slot0 = struct.unpack("<I", bytes(mu.mem_read(vt, 4)))[0]
            self.assertTrue(
                0x635C6001 <= slot0 < 0x63DD6000 and (slot0 & 1),
                f"0x{vt:08x} invalid Thumb code slot0 0x{slot0:08x}",
            )

        mu.mem_write(0x604D8CA4, struct.pack("<I", 0x09915000))
        mu.mem_write(SCRATCH, b"\x00" * 0x200000)
        liro_tcb = SCRATCH + 0x28000
        mu.mem_write(liro_tcb + 0x18, struct.pack("<I", 1))
        mu.mem_write(liro_tcb + 0x24, struct.pack("<I", 1))
        mu.mem_write(liro_tcb + 0x00, struct.pack("<II", liro_tcb, liro_tcb))
        mu.mem_write(liro_tcb + 0x3C, struct.pack("<II", liro_tcb + 0x3C, liro_tcb + 0x3C))
        mu.reg_write(UC_ARM_REG_C13_C0_3, liro_tcb)
        mu.mem_write(0x01F18000, bytes(mu.mem_read(0x01F1A000, 0x40)))

        b0, b1, b2 = SCRATCH + 0x100280, SCRATCH + 0x120280, SCRATCH + 0x140280
        str_zero = SCRATCH + 0x70000
        argv_16 = SCRATCH + 0x70100
        mu.mem_write(str_zero, b"0\x00\x00\x00")
        mu.mem_write(argv_16, struct.pack("<16I", *([str_zero] * 16)))

        snaps = (
            (0x00104000, bytes(mu.mem_read(0x00104000, 0x2C000))),
            (0x00500000, bytes(mu.mem_read(0x00500000, 0x460000))),
            (0x00A00000, bytes(mu.mem_read(0x00A00000, 0xA0000))),
            (0x01F18000, bytes(mu.mem_read(0x01F18000, 0x4000))),
            (liro_tcb, bytes(mu.mem_read(liro_tcb, 0x200))),
            (0x09900000, bytes(mu.mem_read(0x09900000, 0x40000))),
            (0x64040000, bytes(mu.mem_read(0x64040000, 0xFA0000))),
        )
        base_cpsr = mu.reg_read(UC_ARM_REG_CPSR) & 0x00FFFFFF
        ret_base = 0x01FF8000
        sp_v = 0x01F1BF00
        arg_sets = (
            (b0, b1, b2, b2),
            (0, b1, b2, b2),
            (b0, 0, b2, b2),
            (b0, b1, 0, b2),
            (0, 0, 0, 0),
            (1, b1, 0, 0),
            (3, argv_16, 0, 0),
        )

        def run_one(fva: int, d_off: int, vt_val: int, tm: int, ai: int) -> None:
            stub_hits.clear()
            for s_va, s_bytes in snaps:
                mu.mem_write(s_va, s_bytes)
            mu.reg_write(UC_ARM_REG_C13_C0_3, liro_tcb)
            mu.reg_write(UC_ARM_REG_CPSR, base_cpsr)
            w_head = vt_val if vt_val else (0 if tm == 0 else b2)
            fill_w = 0 if tm == 0 else b2
            mu.mem_write(
                b0, struct.pack("<16I", w_head, b1, b2, fill_w, *([fill_w] * 12)) + b"\x00" * 0x2000
            )
            mu.mem_write(
                b1, struct.pack("<16I", w_head, b2, b0, fill_w, *([fill_w] * 12)) + b"\x00" * 0x2000
            )
            mu.mem_write(
                b2,
                struct.pack("<16I", 0x644E6370 if vt_val else fill_w, b1, b0, fill_w, *([fill_w] * 12))
                + b"\x00" * 0x2000,
            )
            a0, a1, a2, a3 = arg_sets[ai]
            for r_id, rv_v in zip(
                (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), (a0, a1, a2, a3)
            ):
                mu.reg_write(r_id, rv_v & 0xFFFFFFFF)
            for cs_r in CS_REGS:
                mu.reg_write(cs_r, 0x55AA0000 | cs_r)
            mu.mem_write(sp_v, struct.pack("<16I", *([b2] * 16)))
            mu.reg_write(UC_ARM_REG_SP, sp_v)
            mu.reg_write(UC_ARM_REG_LR, ret_base | 1)
            mu.emu_start((fva + d_off) | 1, ret_base, count=250_000)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), ret_base, f"0x{fva:08x} did not return")
            self.assertEqual(mu.reg_read(UC_ARM_REG_SP), sp_v, f"0x{fva:08x} SP mismatch")
            self.assertEqual(stub_hits, [], f"0x{fva:08x} hit stub(s): {stub_hits}")
            for cs_r in CS_REGS:
                self.assertEqual(
                    mu.reg_read(cs_r),
                    0x55AA0000 | cs_r,
                    f"0x{fva:08x} corrupted callee-saved reg {cs_r}",
                )

        # Forward and reverse order-independent replay across all 104 consumer functions:
        for order in (sorted(S9R_7BIN_BATCH1_RECIPES), sorted(S9R_7BIN_BATCH1_RECIPES, reverse=True)):
            for fva in order:
                run_one(fva, *S9R_7BIN_BATCH1_RECIPES[fva])

        # Also exercise the argc == 3 argv branch of [OUT] 0x6360c8e8 on the 7-binary VM:
        run_one(0x6360C8E8, 0, 0x6450D1C0, 0, 6)


if __name__ == "__main__":
    unittest.main()
