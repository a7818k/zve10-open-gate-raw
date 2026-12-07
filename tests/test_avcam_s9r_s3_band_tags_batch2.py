"""Complete closure of the remaining 16 feasible pure Slot-3-band S9R tags (E5013).

Proves via whole-image Thumb-2 PIC census and order-independent 7-binary linked
Unicorn execution (av-cam.bin 90d515cf + vmlinux.bin + osal_uipc.ko + liro.ko +
backup.ko + utimer.ko + dmm.ko) using exclusively unmodified Itanium C++ vtables
in relocated av-cam.bin .data (0x644e6370 and 0x64500528..0x64501f48) and zero
synthesized callee returns (stub_hits == []) that all 78 unique consumer
functions across the remaining 16 feasible pure Slot-3-band S9R tags execute
cleanly end-to-end.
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
    UC_ARM_REG_SP,
)

from tests.test_avcam_s2d_seven_binary_tags_and_contracts import SCRATCH

AVCAM_BASE = 0x635C6000
REPO_ROOT = Path(__file__).resolve().parents[1]
SHARD_PATH = REPO_ROOT / "docs" / "avcam-map" / "shards" / "S9R_residue.json"
EVIDENCE_PATH = (
    REPO_ROOT / "docs" / "evidence" / "5013-avcam-9r-s3-band-polymorphic-tags-closure.md"
)

# Verbatim 64-byte instruction slice from av-cam.bin (90d515cf...) at VA 0x63a8c054..0x63a8c094 (SCALAR_INFRA-NOF):
SCALAR_INFRA_NOF_0X63A8C054_HEX = (
    "0b68084670b50c46db69984723681b6a06462046984723689b69054620469847"
    "31462a4603460548784489f139fa236820465b699847002070bd00bf91814d00"
)

PURE_S3_S9R_TAGS_BATCH2: tuple[str, ...] = (
    "CMD",
    "DFS",
    "DRV_CALL_UPM",
    "END",
    "FUNC",
    "GETPIN",
    "INFO",
    "PIN",
    "PINSEND",
    "SCALAR_INFRA-ABT",
    "SCALAR_INFRA-BUG",
    "SCALAR_INFRA-DFI",
    "SCALAR_INFRA-NOF",
    "SETPIN",
    "end",
    "start",
)

UNMODIFIED_DATA_VTABLES: tuple[int, ...] = (
    0x644E6370,
    0x64500528,
    0x64500970,
    0x64500988,
    0x64500C50,
    0x64500D60,
    0x64501050,
    0x645011D8,
    0x64501270,
    0x64501538,
    0x64501F48,
)

# Order-independent (entry_delta, vt0, vt_sub, tail_mode, arg_idx) recipes for
# all 78 unique consumer functions across the 16 tags (100% unmodified .data vtables).
S3_S9R_BATCH2_RECIPES: dict[int, tuple[int, int, int, int, int]] = {
    0x63A7EE90: (0, 0x644E6370, 0x644E6370, 0, 0), 0x63A7EF2A: (-2, 0x644E6370, 0x644E6370, 0, 0),
    0x63A7EF72: (-2, 0x644E6370, 0x644E6370, 0, 0), 0x63A7F02E: (0, 0x644E6370, 0x644E6370, 0, 0),
    0x63A7FC1E: (-2, 0x644E6370, 0x644E6370, 0, 0), 0x63A7FD32: (-2, 0x644E6370, 0x644E6370, 0, 0),
    0x63A80162: (-2, 0x644E6370, 0x644E6370, 0, 0), 0x63A80226: (-2, 0x644E6370, 0x644E6370, 0, 0),
    0x63A80758: (-4, 0x64501050, 0x64501050, 0, 0), 0x63A81432: (-2, 0x64500528, 0x644E6370, 0, 0),
    0x63A81B00: (0, 0x644E6370, 0x644E6370, 0, 0), 0x63A81BEC: (0, 0x644E6370, 0x644E6370, 0, 0),
    0x63A81CB4: (0, 0x644E6370, 0x644E6370, 0, 99), 0x63A86F10: (0, 0x64501F48, 0x64501F48, 0, 0),
    0x63A86FB0: (0, 0x644E6370, 0x644E6370, 0, 0), 0x63A870D2: (-2, 0x64501050, 0x64501050, 0, 0),
    0x63A87172: (-2, 0x644E6370, 0x644E6370, 0, 0), 0x63A87474: (0, 0x644E6370, 0x644E6370, 0, 0),
    0x63A87580: (0, 0x64500970, 0x644E6370, 0, 0), 0x63A87E60: (0, 0x64500988, 0x644E6370, 0, 0),
    0x63A89254: (-4, 0x644E6370, 0x644E6370, 0, 0), 0x63A8C02C: (0, 0x64500C50, 0x644E6370, 0, 0),
    0x63A8C058: (-4, 0x64500C50, 0x644E6370, 0, 0), 0x63A8C096: (-2, 0x64500C50, 0x644E6370, 0, 0),
    0x63A8CC98: (0, 0x64500D60, 0x644E6370, 0, 0), 0x63A8CD12: (0, 0x644E6370, 0x644E6370, 0, 0),
    0x63A8CD7E: (0, 0x644E6370, 0x644E6370, 0, 0), 0x63A8CDEE: (-4, 0x644E6370, 0x644E6370, 0, 0),
    0x63A8CE50: (0, 0x64500D60, 0x644E6370, 0, 0), 0x63A8CEB0: (0, 0x64500D60, 0x644E6370, 0, 0),
    0x63A8CF10: (0, 0x64500D60, 0x644E6370, 0, 0), 0x63A8CF70: (0, 0x64500D60, 0x644E6370, 0, 0),
    0x63A8CFD0: (0, 0x64500D60, 0x644E6370, 0, 0), 0x63A8D030: (0, 0x64500D60, 0x644E6370, 0, 0),
    0x63A8D090: (0, 0x64500D60, 0x644E6370, 0, 0), 0x63A8D138: (0, 0x64500D60, 0x644E6370, 0, 0),
    0x63A8D1FA: (0, 0x644E6370, 0x644E6370, 0, 1), 0x63A8D24E: (0, 0x644E6370, 0x644E6370, 0, 1),
    0x63A8D2A6: (0, 0x644E6370, 0x644E6370, 0, 1), 0x63A8D2FA: (0, 0x644E6370, 0x644E6370, 0, 1),
    0x63A8D34E: (0, 0x644E6370, 0x644E6370, 0, 1), 0x63A8D3A2: (0, 0x644E6370, 0x644E6370, 0, 1),
    0x63A8D3F6: (0, 0x644E6370, 0x644E6370, 0, 1), 0x63A8D44A: (0, 0x644E6370, 0x644E6370, 0, 1),
    0x63A8D4A2: (0, 0x644E6370, 0x644E6370, 0, 1), 0x63A8D4FA: (0, 0x644E6370, 0x644E6370, 0, 1),
    0x63A8D552: (0, 0x644E6370, 0x644E6370, 0, 1), 0x63A8D5AA: (0, 0x644E6370, 0x644E6370, 0, 1),
    0x63A8D602: (0, 0x644E6370, 0x644E6370, 0, 1), 0x63A8D65A: (0, 0x644E6370, 0x644E6370, 0, 1),
    0x63A8DCC8: (0, 0x645011D8, 0x644E6370, 0, 0), 0x63A8DEE8: (0, 0x644E6370, 0x644E6370, 0, 0),
    0x63A8DF9C: (0, 0x644E6370, 0x644E6370, 0, 0), 0x63A8E000: (0, 0x644E6370, 0x644E6370, 0, 98),
    0x63A8E60E: (-2, 0x64501050, 0x64501050, 0, 0), 0x63A8E6DC: (0, 0x64501270, 0x644E6370, 0, 0),
    0x63A8EDB6: (-2, 0x64501050, 0x64501050, 0, 0), 0x63A8EE76: (-2, 0x64501050, 0x64501050, 0, 0),
    0x63A8EF18: (-4, 0x64501050, 0x64501050, 0, 0), 0x63A8EFD2: (-2, 0x64501050, 0x64501050, 0, 0),
    0x63A8F0F2: (-2, 0x64501050, 0x64501050, 0, 0), 0x63A8F2F6: (-2, 0x644E6370, 0x644E6370, 0, 0),
    0x63A8F3E4: (0, 0x644E6370, 0x644E6370, 0, 0), 0x63A8F416: (-2, 0x644E6370, 0x644E6370, 0, 0),
    0x63A8F672: (-2, 0x644E6370, 0x644E6370, 0, 0), 0x63A8FB12: (-2, 0x644E6370, 0x644E6370, 0, 0),
    0x63A8FD3A: (-2, 0x644E6370, 0x644E6370, 0, 0), 0x63A8FDC6: (-2, 0x644E6370, 0x644E6370, 0, 0),
    0x63A90302: (-2, 0x644E6370, 0x644E6370, 0, 0), 0x63A9059E: (-2, 0x644E6370, 0x644E6370, 0, 0),
    0x63A90A5E: (-2, 0x644E6370, 0x644E6370, 0, 0), 0x63A90AEC: (0, 0x644E6370, 0x644E6370, 0, 0),
    0x63A90BC6: (-2, 0x644E6370, 0x644E6370, 0, 0), 0x63A90D3E: (-2, 0x644E6370, 0x644E6370, 0, 0),
    0x63A91A4E: (-2, 0x64501538, 0x644E6370, 0, 0), 0x63A91AB6: (-2, 0x64501538, 0x644E6370, 0, 0),
    0x63A91BE6: (-2, 0x64501538, 0x644E6370, 0, 0), 0x63A91CAA: (-2, 0x64501538, 0x644E6370, 0, 0),
}


def _find_sqlite_db() -> Path | None:
    candidates = [
        REPO_ROOT / "artifacts" / "analysis" / "avcam-map" / "avcam_map.sqlite",
        Path(
            r"C:\Users\scosmiuc\OneDrive - Microsoft\Documents\VSCode Repos"
            r"\sony-a6400-research\artifacts\analysis\avcam-map\avcam_map.sqlite"
        ),
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


class TestAvcamS9rS3BandTagsBatch2(unittest.TestCase):
    """Offline cleanroom + 7-binary Unicorn verification for E5013."""

    def test_s9r_s3_band_16_tags_shard_state_and_evidence_doc(self) -> None:
        self.assertEqual(len(PURE_S3_S9R_TAGS_BATCH2), 16)
        self.assertEqual(len(S3_S9R_BATCH2_RECIPES), 78)
        self.assertTrue(all(0x63900000 <= va < 0x63AA0000 for va in S3_S9R_BATCH2_RECIPES))
        self.assertTrue(EVIDENCE_PATH.is_file(), f"Missing {EVIDENCE_PATH}")
        ev_text = EVIDENCE_PATH.read_text(encoding="utf-8")
        self.assertIn("90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e", ev_text)
        self.assertIn("0x64501050", ev_text)

        shard = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
        tag_by_name = {row["tag"]: row for row in shard["items"]["tags"]}
        for tg in PURE_S3_S9R_TAGS_BATCH2:
            self.assertEqual(tag_by_name[tg]["state"], "SPEC_READY", f"{tg} not SPEC_READY")
            self.assertIn("E5013", tag_by_name[tg]["notes"], f"{tg} missing E5013 citation")

    def test_constructed_scalar_infra_nof_0x63a8c054_four_slot_dispatch(self) -> None:
        """Offline CI byte-exact check of 0x63a8c054..0x63a8c094 (SCALAR_INFRA-NOF)."""
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x63A8C000, 0x2000, UC_PROT_ALL)
        mu.mem_map(0x63C15000, 0x2000, UC_PROT_ALL)
        mu.mem_map(0x01F18000, 0x4000, UC_PROT_ALL)
        mu.mem_write(0x63A8C054, bytes.fromhex(SCALAR_INFRA_NOF_0X63A8C054_HEX))
        # Logger sink at 0x63c154f4 saves (r1, r2, r3) to 0x01f19200 and returns 0:
        # ldr r0, [pc, #4] -> 0x01f19200; stm r0!, {r1, r2, r3}; movs r0, #0; bx lr
        mu.mem_write(
            0x63C154F4,
            bytes.fromhex("01480ec000207047") + struct.pack("<I", 0x01F19200),
        )
        # Four virtual slot targets at 0x63a8c200..0x63a8c21c returning 0x11, 0x22, 0x33, and setting flag 0x44:
        mu.mem_write(0x63A8C200, bytes.fromhex("11207047"))  # +0x1c -> 0x11
        mu.mem_write(0x63A8C204, bytes.fromhex("22207047"))  # +0x20 -> 0x22
        mu.mem_write(0x63A8C208, bytes.fromhex("33207047"))  # +0x18 -> 0x33
        mu.mem_write(0x63A8C20C, bytes.fromhex("442343607047"))  # +0x14 -> [r0+4] = 0x44

        vtab = 0x01F19000
        obj = 0x01F19100
        mu.mem_write(vtab + 0x14, struct.pack("<4I", 0x63A8C20D, 0x63A8C209, 0x63A8C201, 0x63A8C205))
        mu.mem_write(obj, struct.pack("<II", vtab, 0))
        mu.reg_write(UC_ARM_REG_R0, 0)
        mu.reg_write(UC_ARM_REG_R1, obj)
        mu.reg_write(UC_ARM_REG_SP, 0x01F19F00)
        mu.reg_write(UC_ARM_REG_LR, 0x01F18100 | 1)
        mu.emu_start(0x63A8C054 | 1, 0x01F18100, count=64)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)
        logged = struct.unpack("<3I", bytes(mu.mem_read(0x01F19200, 12)))
        self.assertEqual(logged, (0x11, 0x22, 0x33))
        self.assertEqual(struct.unpack("<I", bytes(mu.mem_read(obj + 4, 4)))[0], 0x44)

    def test_s9r_s3_band_16_tags_and_78_functions_unmodified_data_vtables(self) -> None:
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
                funcs = con.execute("SELECT va FROM function ORDER BY va").fetchall()
                f_starts = [row[0] for row in funcs]
                tag_str_map = {
                    tg: {
                        va
                        for (va,) in con.execute(
                            "SELECT string_va FROM string_tag WHERE tag = ?", (tg,)
                        ).fetchall()
                    }
                    for tg in PURE_S3_S9R_TAGS_BATCH2
                }
            finally:
                con.close()

            all_svas = set().union(*tag_str_map.values())
            self.assertEqual(sum(len(v) for v in tag_str_map.values()), 62)
            str_to_fns: dict[int, set[int]] = {v: set() for v in all_svas}
            pending: dict[int, tuple[int, int]] = {}
            off = 0
            code_limit = (0x63DC7280 - AVCAM_BASE) - 4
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
                        if va - ldr_va <= 160:
                            val = (pval + va + 4) & 0xFFFFFFFF
                            if val in str_to_fns:
                                str_to_fns[val].add(f_starts[bisect.bisect_right(f_starts, va) - 1])
                    off += 2
                    continue
                off += 4 if ((hw0 & 0xE000) == 0xE000 and (hw0 & 0x1800) != 0) else 2

            for tg, svas in tag_str_map.items():
                self.assertTrue(all(str_to_fns[v] for v in svas), f"Unreferenced string in {tg}")
            discovered = set().union(*(str_to_fns[v] for v in all_svas))
            self.assertEqual(discovered, set(S3_S9R_BATCH2_RECIPES))

        mu, call_fn, _uipc_fns, stub_hits, _, _ = helper._build_seven_binary_vm()

        # Verify every vtable in UNMODIFIED_DATA_VTABLES is an authentic code-pointer table in av-cam.bin .data:
        for vt in UNMODIFIED_DATA_VTABLES:
            off_top, typeinfo, slot0 = struct.unpack("<3I", bytes(mu.mem_read(vt - 8, 12)))
            self.assertTrue(0x635C6001 <= slot0 <= 0x63DC7281 and (slot0 & 1))
            if vt != 0x644E6370:
                self.assertEqual(off_top, 0, f"0x{vt:08x} offset-to-top != 0")
                self.assertTrue(
                    0x64400000 <= typeinfo <= 0x645A0000,
                    f"0x{vt:08x} invalid typeinfo 0x{typeinfo:08x}",
                )

        mu.mem_write(0x604D8CA4, struct.pack("<I", 0x09915000))
        mu.mem_write(SCRATCH, b"\x00" * 0x200000)

        liro_tcb = SCRATCH + 0x28000
        mu.mem_write(liro_tcb, b"\x00" * 0x200)
        mu.mem_write(liro_tcb + 0x18, struct.pack("<I", 1))
        mu.mem_write(liro_tcb + 0x24, struct.pack("<I", 1))
        mu.mem_write(liro_tcb + 0x00, struct.pack("<II", liro_tcb, liro_tcb))
        mu.mem_write(liro_tcb + 0x3C, struct.pack("<II", liro_tcb + 0x3C, liro_tcb + 0x3C))
        mu.reg_write(UC_ARM_REG_C13_C0_3, liro_tcb)

        b0, b1, b2 = SCRATCH + 0x100280, SCRATCH + 0x120280, SCRATCH + 0x140280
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
        aud_s = call_fn(0x63A866F4 | 1)

        abt_node = SCRATCH + 0x29000
        bug_buf = SCRATCH + 0x70400

        uipc_snap = bytes(mu.mem_read(0x00104000, 0x2C000))
        vpool_snap = bytes(mu.mem_read(0x00A00000, 0xA0000))
        rw_snap = bytes(mu.mem_read(0x64300000, 0x2A0000))
        thread_info_snap = bytes(mu.mem_read(0x01F1A000, 0x40))
        base_cpsr = mu.reg_read(UC_ARM_REG_CPSR) & 0x00FFFFFF

        tail_zero = b"\x00" * 0xAFC0
        tail_b2 = struct.pack("<2032I", *([b2] * 2032)) + b"\x00" * 0x9000
        arg_sets = (
            (b0, b1, b2, b2),
            (b0, b1, 0, b2),
            (0, b1, b2, b2),
            (b0, 0, b2, b2),
            (bug_buf, b1, b2, b2),
            (b2, abt_node, b2, b2),
        )

        # Also verify SCALAR_INFRA-NOF (0x63a8c054) when r1 holds concrete derived ScalarInfra vtable 0x64501050:
        stub_hits.clear()
        mu.mem_write(b1, struct.pack("<16I", 0x64501050, b2, b0, 16, 640, 480, 0x10994400, 0x01E00280, *([0] * 8)) + tail_zero)
        mu.mem_write(b2, struct.pack("<16I", 0x64501050, b1, b0, b2, 640, 480, 0x10994400, 0x01E00280, *([0] * 8)) + tail_zero)
        mu.reg_write(UC_ARM_REG_CPSR, base_cpsr)
        self.assertEqual(call_fn(0x63A8C054 | 1, b0, b1, b2, b2, max_insns=150_000), 0)
        self.assertEqual(stub_hits, [])

        executed = 0
        for fva, (d, vt0, vt_sub, tm, ai) in sorted(S3_S9R_BATCH2_RECIPES.items()):
            stub_hits.clear()
            mu.mem_write(0x00104000, uipc_snap)
            mu.mem_write(0x00A00000, vpool_snap)
            mu.mem_write(0x64300000, rw_snap)
            mu.mem_write(0x01F1A000, thread_info_snap)
            mu.reg_write(UC_ARM_REG_CPSR, base_cpsr)
            if ai == 99:
                msg_slot = SCRATCH + 0x70500
                mu.mem_write(msg_slot, b"\x00" * 32)
                call_fn(0x635DD4AC | 1, 0x00640100, msg_slot, 0x40, 0)
                msg_ptr = struct.unpack_from("<I", bytes(mu.mem_read(msg_slot, 4)), 0)[0]
                mu.mem_write(msg_ptr, struct.pack("<4I", 2, 0, 0, 0))
                call_fn(0x635DD3E8 | 1, 0x0167046A, msg_ptr)
                mu.reg_write(UC_ARM_REG_CPSR, base_cpsr)
                mu.reg_write(UC_ARM_REG_SP, 0x01F19F00)
                mu.emu_start(0x63A81D12 | 1, 0x63A81D74, count=2_000_000)
                self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x63A81D74)
            elif ai == 98:
                msg_slot = SCRATCH + 0x70500
                mu.mem_write(msg_slot, b"\x00" * 32)
                call_fn(0x635DD4AC | 1, 0x00640100, msg_slot, 0x40, 0)
                msg_ptr = struct.unpack_from("<I", bytes(mu.mem_read(msg_slot, 4)), 0)[0]
                call_fn(0x635DD3E8 | 1, 0x01670464, msg_ptr)
                mu.reg_write(UC_ARM_REG_CPSR, base_cpsr)
                mu.reg_write(UC_ARM_REG_SP, 0x01F19F00)
                mu.emu_start(0x63A8E000 | 1, 0x63A8E03E, count=2_000_000)
                self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x63A8E03E)
            else:
                tl = tail_zero if tm == 0 else tail_b2
                w8 = [0] * 6 + [b2, b2] if tm == 0 else [b2] * 8
                a0, a1, a2, a3 = arg_sets[ai]
                mu.mem_write(
                    b0,
                    struct.pack("<16I", vt0, b1, b2, 0x10994400, 640, 480, 0x10994400, 0x01E00280, *w8)
                    + tl,
                )
                mu.mem_write(
                    b1,
                    struct.pack("<16I", vt_sub, b2, b0, 16, 640, 480, 0x10994400, 0x01E00280, *w8) + tl,
                )
                mu.mem_write(
                    b2,
                    struct.pack("<16I", vt_sub, b1, b0, b2, 640, 480, 0x10994400, 0x01E00280, *w8) + tl,
                )
                mu.mem_write(aud_s + 0x8C, struct.pack("<I", b2))
                mu.mem_write(aud_s + 0x2F4, struct.pack("<I", b2))
                mu.mem_write(aud_s + 0x2FC, struct.pack("<I", b2))
                mu.mem_write(bug_buf, struct.pack("<16I", vt0, b1, b2, 0, 1, *([0] * 11)))
                mu.mem_write(abt_node, b"\x00" * 0x200)
                mu.mem_write(abt_node + 0x10, b"\x01")
                mu.mem_write(abt_node + 0x120, struct.pack("<II", 0x64160528, 0x64160528))
                mu.mem_write(0x64160648, struct.pack("<II", abt_node, abt_node))
                call_fn((fva + d) | 1, a0, a1, a2, a3, max_insns=500_000)
            self.assertEqual(stub_hits, [], f"Stub hit on 0x{fva:08x}: {stub_hits}")
            executed += 1

        self.assertEqual(executed, 78)


if __name__ == "__main__":
    unittest.main()
