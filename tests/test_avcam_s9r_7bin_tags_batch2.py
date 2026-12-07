"""7-binary linked Unicorn closure of 34 additional S9R tags (E7045).

Proves via whole-image Thumb-2 PIC + SQLite + .data string-table census and
order-independent (ascending and descending) 7-binary linked Unicorn execution
(av-cam.bin 90d515cf + vmlinux.bin + osal_uipc.ko + liro.ko + backup.ko +
utimer.ko + dmm.ko + ScalarInfra/AudioIp initializers 0x63a81cb4/0x639e8480)
using exclusively unmodified code-pointer tables in relocated av-cam.bin
.rodata/.data (0x63e37428..0x645a87bc), zero synthesized callee returns
(stub_hits == []), and AAPCS r4..r11 preservation that all 73 unique consumer
functions across 34 S9R tags (137 indexed strings) execute cleanly end-to-end.
"""

from __future__ import annotations

import bisect
import json
from pathlib import Path
import sqlite3
import struct
import unittest

from unicorn import UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_ALL, Uc, UcError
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
EVIDENCE_PATH = REPO_ROOT / "docs" / "evidence" / "7045-avcam-s9r-7bin-tags-batch2.md"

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

# Verbatim 68-byte instruction slice from av-cam.bin (90d515cf...) at VA 0x638bbb9c..0x638bbbe0 (dda_jpg_get_stream_samplingfactor):
DDA_JPG_SAMPLINGFACTOR_0X638BBB9C_HEX = (
    "30b587b00d4602f1100101aafff7aeff044630b9029b0bb928600ae001232b60"
    "07e006482146064ac02378447a44fff7a1fe20466ff05ef307b030bdffd26400a4d26400"
)

S9R_7BIN_TAGS_BATCH2: tuple[str, ...] = (
    "AFmap",
    "ATTR",
    "BASE",
    "Buffering",
    "Core",
    "Core2",
    "CrePIN",
    "IMME",
    "LC",
    "LIF",
    "LockError",
    "MON",
    "OK",
    "PROC",
    "PanelEvf",
    "PanoramaStitch",
    "PanoramaSweepEnd",
    "SCN",
    "STOP",
    "SYNC_MGR",
    "SndPIN",
    "THM",
    "Transfer",
    "UpdateSweepCanvas",
    "WRAP",
    "dda_jpg_decode",
    "dda_jpg_fill",
    "dda_jpg_get_stream_samplingfactor",
    "dda_jpg_stream_anlyze",
    "dda_rc_fill",
    "ddl_set_rcraw_params",
    "ddls_srotate_sa_start_cb",
    "ddls_stitch_sa_start_cb",
    "history",
)

UNMODIFIED_DATA_TABLES_E7045: tuple[int, ...] = (
    0x63E37428,
    0x644E4148,
    0x644E6370,
    0x644E6418,
    0x644E6490,
    0x644E64E0,
    0x644E6530,
    0x644E6760,
    0x644E6788,
    0x644E67B0,
    0x644E67D8,
    0x644E6800,
    0x644E6828,
    0x644E6850,
    0x644E86B8,
    0x644E8708,
    0x644FDF38,
    0x64500528,
    0x6452BE40,
    0x6452BE6C,
    0x645559EC,
    0x64555A04,
    0x64555A28,
    0x645A87BC,
)

# Order-independent (entry_delta, vt_data, tail_mode, arg_idx, max_insns) recipes
# for all 73 unique consumer functions across the 34 S9R tags.
S9R_7BIN_BATCH2_RECIPES: dict[int, tuple[int, int, int, int, int]] = {
    0x635F1B80: (0, 0x644E4148, 0, 0, 250000),
    0x635FF1A4: (0, 0, 0, 0, 250000),
    0x6364FE34: (0, 0x644E6370, 0, 0, 250000),
    0x6365323C: (0, 0, 0, 0, 250000),
    0x6365C5AC: (0, 0x644E6370, 0, 0, 250000),
    0x6365D824: (0, 0, 2, 0, 250000),
    0x63663FEC: (0, 0, 1, 0, 250000),
    0x63665444: (0, 0, 0, 3, 250000),
    0x6369A78A: (-2, 0x644E86B8, 0, 0, 250000),
    0x6369B1AE: (-2, 0x644E8708, 0, 0, 250000),
    0x6369B8AE: (-2, 0x644E6788, 0, 0, 250000),
    0x6369BD5E: (-2, 0x644E6760, 0, 0, 250000),
    0x6369C2CE: (-2, 0x644E67D8, 0, 0, 250000),
    0x6369C7E2: (-2, 0x644E6800, 0, 0, 250000),
    0x6369CCE0: (0, 0x644E6828, 0, 0, 250000),
    0x6369D08E: (-2, 0x644E6850, 0, 0, 250000),
    0x6369D488: (0, 0x644E67B0, 0, 0, 250000),
    0x6369DFE8: (0, 0x644E6370, 0, 0, 250000),
    0x6369E216: (-2, 0x644E6530, 0, 0, 250000),
    0x6369E51E: (-2, 0x644E6418, 0, 0, 250000),
    0x6369E82A: (-2, 0x644E6490, 0, 0, 250000),
    0x6369EB22: (-2, 0x644E64E0, 0, 0, 250000),
    0x636A1308: (0, 0, 0, 0, 250000),
    0x636A141C: (0, 0, 1, 0, 250000),
    0x636A15C6: (-2, 0, 0, 0, 250000),
    0x636A1644: (0, 0, 0, 0, 250000),
    0x6376428A: (-2, 0x6452BE40, 0, 0, 250000),
    0x637642DE: (-2, 0x6452BE40, 0, 0, 250000),
    0x6376433C: (0, 0x6452BE6C, 0, 0, 250000),
    0x63764448: (0, 0x6452BE6C, 0, 0, 250000),
    0x637650CC: (0, 0x6452BE6C, 0, 0, 250000),
    0x637657DC: (0, 0, 2, 0, 250000),
    0x63765828: (0, 0, 0, 0, 250000),
    0x63765874: (0, 0, 0, 0, 250000),
    0x63766924: (0, 0, 3, 0, 250000),
    0x63766B88: (0, 0, 2, 0, 250000),
    0x63766DA8: (0, 0, 2, 0, 250000),
    0x637670A8: (0, 0x6452BE6C, 0, 0, 250000),
    0x63768740: (-4, 0, 1, 0, 250000),
    0x6376A174: (0, 0, 0, 0, 250000),
    0x6376A1E8: (0, 0x6452BE6C, 0, 1, 250000),
    0x6376A240: (0, 0, 0, 0, 250000),
    0x6376A2B8: (0, 0, 0, 0, 250000),
    0x63796200: (0, 0, 0, 0, 250000),
    0x6380F00C: (0, 0, 2, 0, 250000),
    0x6385CC7C: (-4, 0x645A87BC, 0, 0, 250000),
    0x6385CEFC: (0, 0, 0, 0, 250000),
    0x6385CF60: (0, 0, 0, 0, 250000),
    0x638B8464: (0, 0, 0, 0, 250000),
    0x638B88D4: (0, 0, 0, 0, 250000),
    0x638BA69C: (0, 0, 2, 0, 250000),
    0x638BAE10: (0, 0, 1, 0, 250000),
    0x638BB184: (0, 0x644FDF38, 0, 11, 250000),
    0x638BBB08: (0, 0, 0, 0, 250000),
    0x638BBB9C: (0, 0, 0, 0, 250000),
    0x638BBBE0: (0, 0, 0, 0, 250000),
    0x638BBCE4: (0, 0, 0, 0, 250000),
    0x638BBDB4: (0, 0, 0, 0, 250000),
    0x638BD9D0: (0, 0, 0, 0, 250000),
    0x638C9B04: (0, 0x644E6370, 0, 0, 250000),
    0x638C9C44: (0, 0x644E6370, 0, 0, 250000),
    0x638DBE70: (0, 0, 0, 0, 250000),
    0x638F6B30: (0, 0, 1, 0, 250000),
    0x639EC7F8: (0, 0x64555A28, 0, 0, 250000),
    0x639EC83C: (0, 0x64555A04, 0, 0, 250000),
    0x639EC9A4: (0, 0x645559EC, 0, 1, 250000),
    0x639ECFCC: (0, 0, 0, 0, 250000),
    0x639F5D70: (0, 0, 0, 0, 250000),
    0x639F5E08: (0, 0, 0, 0, 250000),
    0x63A01C8E: (-2, 0, 0, 0, 250000),
    0x63A9BDEC: (0, 0x63E37428, 0, 0, 250000),
    0x63A9CCEC: (0, 0, 0, 0, 250000),
    0x63A9D734: (0, 0, 0, 0, 250000),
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


class TestAvcamS9r7BinTagsBatch2(unittest.TestCase):
    """Offline cleanroom + 7-binary order-independent Unicorn verification for E7045."""

    def test_s9r_34_tags_shard_state_and_evidence_doc(self) -> None:
        self.assertEqual(len(S9R_7BIN_TAGS_BATCH2), 34)
        self.assertEqual(len(S9R_7BIN_BATCH2_RECIPES), 73)
        self.assertTrue(EVIDENCE_PATH.is_file(), f"Missing {EVIDENCE_PATH}")
        ev_text = EVIDENCE_PATH.read_text(encoding="utf-8")
        self.assertIn(
            "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e",
            ev_text,
        )
        self.assertIn("0x638bbb9c", ev_text)
        self.assertIn("0x639e8480", ev_text)

        shard = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
        tag_by_name = {row["tag"]: row for row in shard["items"]["tags"]}
        for tg in S9R_7BIN_TAGS_BATCH2:
            self.assertEqual(tag_by_name[tg]["state"], "SPEC_READY", f"{tg} not SPEC_READY")
            self.assertIn("E7045", tag_by_name[tg]["notes"], f"{tg} missing E7045 citation")

    def test_constructed_dda_jpg_samplingfactor_0x638bbb9c_all_three_branches(self) -> None:
        """Offline CI byte-exact check of 0x638bbb9c..0x638bbbe0 across all 3 status/factor branches."""
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x638BB000, 0x2000, UC_PROT_ALL)
        mu.mem_map(0x63D2B000, 0x2000, UC_PROT_ALL)
        mu.mem_map(0x01F18000, 0x4000, UC_PROT_ALL)
        mu.mem_write(0x638BBB9C, bytes.fromhex(DDA_JPG_SAMPLINGFACTOR_0X638BBB9C_HEX))
        # Parser 0x638bbb08: reads (ret_status, factor) from [r1] and writes factor to [r2+4] ([sp+8]):
        # ldr r0, [r1]; ldr r3, [r1, #4]; str r3, [r2, #4]; bx lr
        mu.mem_write(0x638BBB08, bytes.fromhex("08684b6853607047"))
        # Error logger 0x638bb910: saves (r1=err, r3=line) to 0x01f19300 and returns 0:
        # ldr r0, [pc, #4]; str r1, [r0]; str r3, [r0, #4]; bx lr
        mu.mem_write(
            0x638BB910,
            bytes.fromhex("0148016043607047") + struct.pack("<I", 0x01F19300),
        )
        # Status mapper 0x63d2b290: adds r0, #0x10; bx lr
        mu.mem_write(0x63D2B290, bytes.fromhex("10307047"))

        out_ptr = 0x01F19100
        stream_ctx = 0x01F19200

        # Branch 1: status == 0, factor == 0 -> [out_ptr] = 0, return 0x10
        mu.mem_write(out_ptr, struct.pack("<I", 0xFFFFFFFF))
        mu.mem_write(stream_ctx + 0x10, struct.pack("<II", 0, 0))
        mu.reg_write(UC_ARM_REG_R0, 0)
        mu.reg_write(UC_ARM_REG_R1, out_ptr)
        mu.reg_write(UC_ARM_REG_R2, stream_ctx)
        mu.reg_write(UC_ARM_REG_SP, 0x01F19F00)
        mu.reg_write(UC_ARM_REG_LR, 0x01F18100 | 1)
        mu.emu_start(0x638BBB9C | 1, 0x01F18100, count=64)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0x10)
        self.assertEqual(struct.unpack("<I", bytes(mu.mem_read(out_ptr, 4)))[0], 0)

        # Branch 2: status == 0, factor == 7 -> [out_ptr] = 1, return 0x10
        mu.mem_write(out_ptr, struct.pack("<I", 0xFFFFFFFF))
        mu.mem_write(stream_ctx + 0x10, struct.pack("<II", 0, 7))
        mu.reg_write(UC_ARM_REG_R0, 0)
        mu.reg_write(UC_ARM_REG_R1, out_ptr)
        mu.reg_write(UC_ARM_REG_R2, stream_ctx)
        mu.reg_write(UC_ARM_REG_SP, 0x01F19F00)
        mu.reg_write(UC_ARM_REG_LR, 0x01F18100 | 1)
        mu.emu_start(0x638BBB9C | 1, 0x01F18100, count=64)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0x10)
        self.assertEqual(struct.unpack("<I", bytes(mu.mem_read(out_ptr, 4)))[0], 1)

        # Branch 3: status == 0x22 -> logs (0x22, 0xc0), leaves [out_ptr] untouched, returns 0x32
        mu.mem_write(out_ptr, struct.pack("<I", 0xAAAAAAAA))
        mu.mem_write(0x01F19300, struct.pack("<II", 0, 0))
        mu.mem_write(stream_ctx + 0x10, struct.pack("<II", 0x22, 7))
        mu.reg_write(UC_ARM_REG_R0, 0)
        mu.reg_write(UC_ARM_REG_R1, out_ptr)
        mu.reg_write(UC_ARM_REG_R2, stream_ctx)
        mu.reg_write(UC_ARM_REG_SP, 0x01F19F00)
        mu.reg_write(UC_ARM_REG_LR, 0x01F18100 | 1)
        mu.emu_start(0x638BBB9C | 1, 0x01F18100, count=64)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0x32)
        self.assertEqual(struct.unpack("<I", bytes(mu.mem_read(out_ptr, 4)))[0], 0xAAAAAAAA)
        self.assertEqual(struct.unpack("<II", bytes(mu.mem_read(0x01F19300, 8))), (0x22, 0xC0))

    def test_s9r_34_tags_and_73_functions_seven_binary_order_independent(self) -> None:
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
                    for tg in S9R_7BIN_TAGS_BATCH2
                }
                all_svas = set().union(*tag_str_map.values())
                self.assertEqual(sum(len(v) for v in tag_str_map.values()), 137)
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

            verified_dead = {
                "OK": {0x63F0967F},
                "PanelEvf": {0x63F69BBE, 0x63F69BE6},
                "STOP": {0x63EB7BE4},
                "THM": {0x63EB7C26, 0x63EB7C54},
            }
            for tg, svas in tag_str_map.items():
                dead = {v for v in svas if not str_to_fns[v]}
                self.assertEqual(dead, verified_dead.get(tg, set()), f"Unexpected dead set in {tg}")
                for dv in dead:
                    self.assertEqual(img.find(struct.pack("<I", dv)), -1)
            discovered = set().union(*(str_to_fns[v] for v in all_svas))
            self.assertEqual(discovered, set(S9R_7BIN_BATCH2_RECIPES))

        mu, call_fn, _uipc_fns, stub_hits, _, _ = helper._build_seven_binary_vm()

        for vt in UNMODIFIED_DATA_TABLES_E7045:
            self.assertTrue(0x63DD6000 <= vt < 0x645ACE98, f"0x{vt:08x} outside .rodata/.data")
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

        mu.reg_write(UC_ARM_REG_SP, 0x01F19F00)
        mu.emu_start(0x63A81CB4 | 1, 0x63A81D12, count=20_000_000)
        sds_desc = SCRATCH + 0x26000
        call_fn(0x63A7D558 | 1, 0xE0B00, 0x1000, sds_desc, 0)
        cur_hdl = struct.unpack_from("<H", bytes(mu.mem_read(sds_desc + 4, 2)), 0)[0]
        for sfn in (0x63A87F68, 0x63A8D9D4):
            ssm = call_fn(sfn | 1)
            mu.mem_write(ssm + 0x500, struct.pack("<16I", *([0x10994400] * 16)))
            mu.mem_write(ssm + 0x818, struct.pack("<16H", *([cur_hdl] * 16)))
            mu.mem_write(ssm + 4, struct.pack("<H", 0xFFFF))
        call_fn(0x63A866F4 | 1)
        audio_tbl = SCRATCH + 0x2A000
        call_fn(0x639E8480 | 1, audio_tbl)

        b0, b1, b2 = SCRATCH + 0x100280, SCRATCH + 0x120280, SCRATCH + 0x140280
        cam_ctx = SCRATCH + 0x160000
        out_sink = SCRATCH + 0x2B000
        cstr_ok = SCRATCH + 0x70200
        str_zero = SCRATCH + 0x70000
        argv_16 = SCRATCH + 0x70100
        mu.mem_write(str_zero, b"0\x00\x00\x00")
        mu.mem_write(cstr_ok, b"OK\x00\x00")
        mu.mem_write(argv_16, struct.pack("<16I", *([str_zero] * 16)))

        ko_snaps = []
        for base_va, sz in (
            (0x00100000, 0x30000),
            (0x00300000, 0x30000),
            (0x00500000, 0x40000),
            (0x00600000, 0xA0000),
            (0x00700000, 0x30000),
            (0x00900000, 0x30000),
        ):
            try:
                ko_snaps.append((base_va, bytes(mu.mem_read(base_va, sz))))
            except UcError:
                pass

        full_snaps = tuple(ko_snaps) + (
            (0x01F18000, bytes(mu.mem_read(0x01F18000, 0x4000))),
            (liro_tcb, bytes(mu.mem_read(liro_tcb, 0x200))),
            (audio_tbl, b"\x00" * 0x400),
            (0x00A00000, bytes(mu.mem_read(0x00A00000, 0xA0000))),
            (0x09900000, bytes(mu.mem_read(0x09900000, 0x40000))),
            (0x64040000, bytes(mu.mem_read(0x64040000, 0xFA0000))),
        )
        base_cpsr = mu.reg_read(UC_ARM_REG_CPSR) & 0x00FFFFFF
        ret_base = 0x01FF8000
        sp_v = 0x01F1BF00
        tail_zero = b"\x00" * 0x8FC0
        tail_b2 = struct.pack("<2032I", *([b2] * 2032)) + b"\x00" * 0x7000
        arg_sets = (
            (b0, b1, b2, b2),
            (0, b1, b2, b2),
            (b0, 0, b2, b2),
            (b0, b1, 0, b2),
            (0, 0, 0, 0),
            (1, b1, 0, 0),
            (3, argv_16, 0, 0),
            (b0, 1, b2, b2),
            (1, 0, 0, 0),
            (2, argv_16, 0, 0),
            (1, b1, b2, b2),
            (b0, b1, b2, 1),
        )

        def setup_buffers(vt_val: int, tm: int) -> None:
            vt_def = vt_val if vt_val else 0x64500528
            mu.mem_write(cam_ctx, struct.pack("<4I", vt_def, cstr_ok, 0, 0) + b"\x00" * 0xFFF0)
            mu.mem_write(cam_ctx + 0x4D8, struct.pack("<I", cam_ctx))
            mu.mem_write(out_sink, b"\x00" * 0x400)
            if tm == 0:
                w_head = vt_val if vt_val else 0
                mu.mem_write(b0, struct.pack("<16I", w_head, b1, b2, 0, *([0] * 12)) + tail_zero)
                mu.mem_write(b1, struct.pack("<16I", w_head, b2, b0, 0, *([0] * 12)) + tail_zero)
                mu.mem_write(
                    b2,
                    struct.pack("<16I", 0x644E6370 if vt_val else 0, b1, b0, 0, *([0] * 12))
                    + tail_zero,
                )
                mu.mem_write(sp_v, struct.pack("<32I", *([b2] * 32)))
            elif tm == 1:
                w_head = vt_val if vt_val else b2
                mu.mem_write(b0, struct.pack("<16I", w_head, b1, b2, b2, *([b2] * 12)) + tail_b2)
                mu.mem_write(b1, struct.pack("<16I", w_head, b2, b0, b2, *([b2] * 12)) + tail_b2)
                mu.mem_write(b2, struct.pack("<16I", vt_def, b1, b0, b2, *([b2] * 12)) + tail_b2)
                mu.mem_write(sp_v, struct.pack("<32I", *([b2] * 32)))
            elif tm == 2:
                mu.mem_write(
                    b0, struct.pack("<16I", cam_ctx, 1, b2, cam_ctx, *([0] * 12)) + tail_zero
                )
                mu.mem_write(b0 + 0x64, struct.pack("<I", out_sink))
                mu.mem_write(b0 + 0x80, struct.pack("<I", cam_ctx))
                mu.mem_write(b0 + 0xBC, struct.pack("<I", out_sink))
                mu.mem_write(
                    b1, struct.pack("<16I", cam_ctx, 1, b0, cam_ctx, *([0] * 12)) + tail_zero
                )
                mu.mem_write(b2, struct.pack("<16I", 0, 0, 0, 0, *([0] * 12)) + tail_zero)
                mu.mem_write(sp_v, b"\x00" * 0x100)
            elif tm == 3:
                mu.mem_write(
                    b2, struct.pack("<16I", cam_ctx, 1, 16, 16, *([16] * 12)) + tail_zero
                )
                mu.mem_write(
                    b0,
                    struct.pack("<16I", cam_ctx, cam_ctx, 16, cam_ctx, 16, *([16] * 11))
                    + tail_zero,
                )
                mu.mem_write(b0 + 0x44, struct.pack("<I", 16))
                mu.mem_write(b0 + 0x64, struct.pack("<I", out_sink))
                mu.mem_write(b0 + 0xBC, struct.pack("<I", out_sink))
                mu.mem_write(
                    b1, struct.pack("<16I", cam_ctx, cam_ctx, 16, cam_ctx, *([16] * 12)) + tail_zero
                )
                mu.mem_write(sp_v, struct.pack("<32I", *([b2] * 32)))

        def run_one(fva: int, d_off: int, vt_val: int, tm: int, ai: int, max_cnt: int) -> None:
            stub_hits.clear()
            for s_va, s_bytes in full_snaps:
                mu.mem_write(s_va, s_bytes)
            mu.reg_write(UC_ARM_REG_C13_C0_3, liro_tcb)
            mu.reg_write(UC_ARM_REG_CPSR, base_cpsr)
            setup_buffers(vt_val, tm)
            a0, a1, a2, a3 = arg_sets[ai]
            for r_id, rv_v in zip(
                (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), (a0, a1, a2, a3)
            ):
                mu.reg_write(r_id, rv_v & 0xFFFFFFFF)
            for cs_r in CS_REGS:
                mu.reg_write(cs_r, 0x55AA0000 | cs_r)
            mu.reg_write(UC_ARM_REG_SP, sp_v)
            mu.reg_write(UC_ARM_REG_LR, ret_base | 1)
            mu.emu_start((fva + d_off) | 1, ret_base, count=max_cnt)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), ret_base, f"0x{fva:08x} did not return")
            self.assertEqual(mu.reg_read(UC_ARM_REG_SP), sp_v, f"0x{fva:08x} SP mismatch")
            self.assertEqual(stub_hits, [], f"0x{fva:08x} hit stub(s): {stub_hits}")
            for cs_r in CS_REGS:
                self.assertEqual(
                    mu.reg_read(cs_r),
                    0x55AA0000 | cs_r,
                    f"0x{fva:08x} corrupted callee-saved reg {cs_r}",
                )

        for order in (sorted(S9R_7BIN_BATCH2_RECIPES), sorted(S9R_7BIN_BATCH2_RECIPES, reverse=True)):
            for fva in order:
                run_one(fva, *S9R_7BIN_BATCH2_RECIPES[fva])


if __name__ == "__main__":
    unittest.main()
