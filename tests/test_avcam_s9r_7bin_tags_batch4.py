"""7-binary linked Unicorn closure of 6 disjoint S9R tags via COW page rollback (E7048).

Proves via whole-image Thumb-2 PIC + SQLite + .data string-table census and
order-independent (ascending and descending) 7-binary linked Unicorn execution
with 4-KiB copy-on-write (COW) dirty-page rollback (av-cam.bin 90d515cf +
vmlinux.bin + osal_uipc.ko + liro.ko + backup.ko + utimer.ko + dmm.ko +
ScalarInfra/AudioIp/AedDrv/DfeMgr initializers 0x63a81cb4/0x639e8480/0x6376a67c/
0x6378d490), using exclusively unmodified code-pointer tables in relocated
av-cam.bin .data (0x644e33c8, 0x644e6370, 0x644f8748, 0x644fb4a0), zero
synthesized callee returns (stub_hits == []), and AAPCS r4..r11 preservation
that all 38 unique consumer functions across 6 disjoint S9R tags (67 indexed
strings: 65 active + 2 verified zero-xref dead-stripped strings in Debug)
execute cleanly end-to-end.
"""

from __future__ import annotations

import bisect
import json
import os
from pathlib import Path
import sqlite3
import struct
import subprocess
import unittest

from unicorn import UC_ARCH_ARM, UC_HOOK_MEM_WRITE, UC_MODE_THUMB, UC_PROT_ALL, Uc, UcError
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
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
)

from tests.test_avcam_s2d_seven_binary_tags_and_contracts import SCRATCH
from tools.research import avcam_s9r_tag_v2_specs as tv2

AVCAM_BASE = 0x635C6000
REPO_ROOT = Path(__file__).resolve().parents[1]
SHARD_PATH = REPO_ROOT / "docs" / "avcam-map" / "shards" / "S9R_residue.json"
EVIDENCE_PATH = REPO_ROOT / "docs" / "evidence" / "7048-avcam-s9r-7bin-tags-batch4.md"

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

# Verbatim 60-byte instruction slice from av-cam.bin (90d515cf...) at VA 0x63773864..0x637738a0 (SMOD packet builder):
SMOD_0X63773864_HEX = (
    "13b5032101a8f0f767fb30b90a4903307944f0f71dfb03200ce0019800245ef1"
    "ecf20123447003700d3383700198f0f76bfb20461cbd00bff3c37700"
)

S9R_7BIN_TAGS_BATCH4: tuple[str, ...] = (
    "DFE",
    "Debug",
    "EDTSA",
    "NotifyStillInfo",
    "SMOD",
    "Warning",
)

UNMODIFIED_DATA_TABLES_E7048: tuple[int, ...] = (
    0x644E33C8,
    0x644E6370,
    0x644F8748,
    0x644FB4A0,
)

# Order-independent (entry_delta, vt_data, tail_mode, arg_idx, max_insns) recipes
# for all 38 unique consumer functions across the 6 S9R tags.
S9R_7BIN_BATCH4_RECIPES: dict[int, tuple[int, int, int, int, int]] = {
    0x63764AFC: (0, 0, 5, 3, 300000),
    0x63764B70: (0, 0, 5, 0, 300000),
    0x63764BAC: (0, 0, 0, 0, 300000),
    0x63764CC0: (0, 0, 5, 0, 300000),
    0x6376AF98: (0, 0, 0, 0, 300000),
    0x63773800: (0, 0, 5, 3, 300000),
    0x63773864: (0, 0, 5, 0, 300000),
    0x637738A0: (0, 0, 5, 0, 300000),
    0x637738DC: (0, 0, 5, 0, 300000),
    0x63773918: (0, 0, 5, 0, 300000),
    0x63773C48: (0, 0, 5, 0, 300000),
    0x63773E6C: (0, 0, 5, 0, 300000),
    0x63773ED4: (0, 0, 5, 0, 300000),
    0x63774310: (0, 0, 5, 0, 300000),
    0x638A62F0: (0, 0, 5, 2, 300000),
    0x638A83F0: (0, 0, 5, 0, 300000),
    0x638BD9D0: (0, 0, 5, 0, 300000),
    0x638C6F74: (0, 0, 5, 2, 300000),
    0x638CAE38: (0, 0, 5, 0, 300000),
    0x638CC828: (0, 0, 2, 0, 300000),
    0x638D10DC: (0, 0x644E33C8, 0, 0, 300000),
    0x638D21F0: (0, 0, 5, 0, 300000),
    0x638D23DC: (0, 0, 5, 0, 300000),
    0x638D3FEC: (0, 0, 5, 0, 300000),
    0x638D4394: (0, 0, 5, 0, 300000),
    0x638DAEA8: (0, 0, 5, 0, 300000),
    0x638DBE70: (0, 0, 5, 0, 300000),
    0x638DE658: (0, 0, 5, 0, 300000),
    0x638DED00: (0, 0, 5, 0, 300000),
    0x638EAB06: (0, 0, 5, 0, 300000),
    0x638F34D4: (0, 0, 5, 0, 300000),
    0x638F3F2C: (0, 0, 5, 0, 300000),
    0x63902874: (0, 0, 5, 0, 300000),
    0x6392129A: (0, 0, 5, 6, 300000),
    0x6392147A: (0, 0, 5, 6, 300000),
    0x63A20BA0: (0, 0, 5, 0, 300000),
    0x63A2155C: (0, 0, 5, 0, 300000),
    0x63A218BC: (0, 0, 5, 0, 300000),
}


def _find_sqlite_db() -> Path | None:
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
            candidates.append(
                common_root / "artifacts" / "analysis" / "avcam-map" / "avcam_map.sqlite"
            )
    except (OSError, subprocess.SubprocessError):
        pass
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


class TestAvcamS9r7BinTagsBatch4(unittest.TestCase):
    """Offline cleanroom + 7-binary COW-rollback Unicorn verification of 6 S9R tags (E7048)."""

    def test_s9r_6_tags_shard_state_and_evidence_doc(self) -> None:
        self.assertEqual(len(S9R_7BIN_TAGS_BATCH4), 6)
        self.assertEqual(len(S9R_7BIN_BATCH4_RECIPES), 38)
        self.assertTrue(EVIDENCE_PATH.is_file(), f"Missing {EVIDENCE_PATH}")
        ev_text = EVIDENCE_PATH.read_text(encoding="utf-8")
        self.assertIn(
            "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e",
            ev_text,
        )
        self.assertIn("0x63773864", ev_text)
        self.assertIn("0x638d10dc", ev_text)
        self.assertIn("0x638d4394", ev_text)
        self.assertIn("0x644fb4a0", ev_text)

        shard = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
        tag_by_name = {row["tag"]: row for row in shard["items"]["tags"]}
        for tg in S9R_7BIN_TAGS_BATCH4:
            self.assertEqual(tag_by_name[tg]["state"], "SPEC_READY", f"{tg} not SPEC_READY")
            self.assertIn("E7048", tag_by_name[tg]["notes"], f"{tg} missing E7048 citation")

    def test_constructed_smod_0x63773864_both_alloc_branches(self) -> None:
        """Offline CI byte-exact check of 0x63773864..0x637738a0 ([SMOD] packet builder, both branches)."""
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x63763000, 0x12000, UC_PROT_ALL)
        mu.mem_map(0x63CD1000, 0x2000, UC_PROT_ALL)
        mu.mem_map(0x01F18000, 0x4000, UC_PROT_ALL)
        mu.mem_write(0x63773864, bytes.fromhex(SMOD_0X63773864_HEX))
        mu.mem_write(
            0x63763F3C,
            bytes.fromhex("034a126812b102600120704700207047") + struct.pack("<I", 0x01F19100),
        )
        mu.mem_write(
            0x63763EB4,
            bytes.fromhex("014a1060704700bf") + struct.pack("<I", 0x01F19104),
        )
        mu.mem_write(
            0x63CD1E5E,
            bytes.fromhex("0148704700bf") + struct.pack("<I", 0x01F19200),
        )
        mu.mem_write(
            0x63763F6C,
            bytes.fromhex("01490860704700bf") + struct.pack("<I", 0x01F19108),
        )

        # Branch A: alloc returns 0 -> logs severity 3 and returns error code 3
        mu.mem_write(0x01F19100, struct.pack("<3I", 0, 0, 0))
        mu.reg_write(UC_ARM_REG_SP, 0x01F19F00)
        mu.reg_write(UC_ARM_REG_LR, 0x01F18100 | 1)
        mu.emu_start(0x63773864 | 1, 0x01F18100, count=64)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 3)
        self.assertEqual(struct.unpack("<I", bytes(mu.mem_read(0x01F19104, 4)))[0], 3)

        # Branch B: alloc returns handle 0x88 -> writes [0x01, 0x00, 0x0e] payload, sends 0x88, returns 0
        mu.mem_write(0x01F19100, struct.pack("<3I", 0x88, 0, 0))
        mu.mem_write(0x01F19200, b"\xff\xff\xff\xff")
        mu.reg_write(UC_ARM_REG_SP, 0x01F19F00)
        mu.reg_write(UC_ARM_REG_LR, 0x01F18100 | 1)
        mu.emu_start(0x63773864 | 1, 0x01F18100, count=64)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)
        self.assertEqual(bytes(mu.mem_read(0x01F19200, 3)), b"\x01\x00\x0e")
        self.assertEqual(struct.unpack("<I", bytes(mu.mem_read(0x01F19108, 4)))[0], 0x88)

    def test_s9r_6_tags_and_38_functions_seven_binary_order_independent(self) -> None:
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
        self.assertEqual(
            img[0x63773864 - AVCAM_BASE : 0x637738A0 - AVCAM_BASE].hex(),
            SMOD_0X63773864_HEX,
        )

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
                    for tg in S9R_7BIN_TAGS_BATCH4
                }
                all_svas = set().union(*tag_str_map.values())
                self.assertEqual(sum(len(v) for v in tag_str_map.values()), 67)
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

            verified_dead = {"Debug": {0x63F08530, 0x63F08542}}
            for tg, svas in tag_str_map.items():
                dead = {v for v in svas if not str_to_fns[v]}
                self.assertEqual(dead, verified_dead.get(tg, set()), f"Unexpected dead set in {tg}")
                for dv in dead:
                    self.assertEqual(img.find(struct.pack("<I", dv)), -1)
                    self.assertEqual(img.find(struct.pack(">I", dv)), -1)
            discovered = set().union(*(str_to_fns[v] for v in all_svas))
            self.assertEqual(discovered, set(S9R_7BIN_BATCH4_RECIPES))

        mu, call_fn, _uipc_fns, stub_hits, uipc_sends, _uipc_reg = helper._build_seven_binary_vm()

        for vt in UNMODIFIED_DATA_TABLES_E7048:
            self.assertTrue(0x64400000 <= vt < 0x645ACE98, f"0x{vt:08x} outside .data")
            slot0 = struct.unpack("<I", bytes(mu.mem_read(vt, 4)))[0]
            self.assertTrue(
                0x635C6001 <= slot0 < 0x63DC7280 and (slot0 & 1),
                f"0x{vt:08x} invalid Thumb code slot0 0x{slot0:08x}",
            )

        # Configure Cortex-A9 outer_cache / dma_ops external data symbols in liro.ko
        vm_txt = bytes(mu.mem_read(0x60108000, 0x200000))
        vmlinux_bx_lr = next(
            0x60108000 + off
            for off in range(0, len(vm_txt) - 4, 4)
            if vm_txt[off : off + 4] == b"\x1e\xff\x2f\xe1"
        )
        liro_ops1 = struct.unpack("<I", bytes(mu.mem_read(0x00300A54, 4)))[0]
        liro_ops2 = struct.unpack("<I", bytes(mu.mem_read(0x00300A58, 4)))[0]
        mu.mem_write(liro_ops1 + 0x1C, struct.pack("<I", vmlinux_bx_lr))
        mu.mem_write(liro_ops2 + 0x04, struct.pack("<I", 0))

        mu.mem_write(0x604D8CA4, struct.pack("<I", 0x09915000))
        mu.mem_write(SCRATCH, b"\x00" * 0x200000)
        liro_tcb = SCRATCH + 0x28000
        mu.mem_write(liro_tcb + 0x18, struct.pack("<I", 1))
        mu.mem_write(liro_tcb + 0x24, struct.pack("<I", 1))
        mu.mem_write(liro_tcb + 0x00, struct.pack("<II", liro_tcb, liro_tcb))
        mu.mem_write(liro_tcb + 0x3C, struct.pack("<II", liro_tcb + 0x3C, liro_tcb + 0x3C))
        mu.reg_write(UC_ARM_REG_C13_C0_3, liro_tcb)
        mu.mem_write(0x01F18000, bytes(mu.mem_read(0x01F1A000, 0x40)))

        off_word = struct.unpack("<I", bytes(mu.mem_read(0x6376ACD8, 4)))[0]
        sa_pa_va = (0x6376ACD6 + off_word) & 0xFFFFFFFF
        mu.mem_write(sa_pa_va, struct.pack("<I", 0x14080000))
        mu.mem_write(0x74080000, b"\x00" * 0x4000)

        mu.reg_write(UC_ARM_REG_SP, 0x01F19F00)
        mu.emu_start(0x63A81CB4 | 1, 0x63A81D12, count=20_000_000)
        out_sink = SCRATCH + 0x2B000
        mu.mem_write(out_sink, b"\x00" * 0x400)
        sds_desc = SCRATCH + 0x26000
        call_fn(0x63A7D558 | 1, 0xE0B00, 0x1000, sds_desc, 0)
        cur_hdl = struct.unpack_from("<H", bytes(mu.mem_read(sds_desc, 8)), 4)[0]
        for sfn in (0x63A87F68, 0x63A8D9D4):
            ssm = call_fn(sfn | 1)
            mu.mem_write(ssm + 0x500, struct.pack("<16I", *([0x14080000] * 16)))
            mu.mem_write(ssm + 0x818, struct.pack("<16H", *([cur_hdl] * 16)))
            mu.mem_write(ssm + 4, struct.pack("<H", 0xFFFF))
        call_fn(0x63A866F4 | 1)
        audio_tbl = SCRATCH + 0x2A000
        call_fn(0x639E8480 | 1, audio_tbl)

        gs_s2 = call_fn(0x63921CC0 | 1)
        gs_s3 = call_fn(0x638FA358 | 1)
        gs_cfg = SCRATCH + 0x74000
        gs_slots = [call_fn(0x63921CCC | 1, idx) for idx in range(4)]
        mu.mem_write(gs_cfg, b"\x00" * 0x400)
        mu.mem_write(gs_cfg + 0x26, struct.pack("<H", 1))
        mu.mem_write(gs_s2 + 4, struct.pack("<I", gs_cfg))
        mu.mem_write(gs_s3 + 0x60, struct.pack("<I", gs_cfg))
        for slot in gs_slots:
            mu.mem_write(slot, struct.pack("<32I", *([gs_cfg] * 32)))

        b0, b1, b2 = SCRATCH + 0x0B8000, SCRATCH + 0x120280, SCRATCH + 0x140280
        aed_obj = SCRATCH + 0x20000
        mu.mem_write(aed_obj, b"\x00" * 0x2000)
        call_fn(0x6376A67C | 1, aed_obj)
        mu.mem_write(aed_obj + 0xB0, struct.pack("<I", b2))

        s84_cell = SCRATCH + 0x23A00
        s84_inner = SCRATCH + 0x23B00
        mu.mem_write(s84_inner, struct.pack("<I", 1) + b"\x00" * 0x1FC)
        mu.mem_write(s84_cell, struct.pack("<I", s84_inner) + b"\x00" * 0x1FC)
        for scan_va in range(0x63844000, 0x63846000, 2):
            hw = struct.unpack_from("<H", img, scan_va - AVCAM_BASE)[0]
            if hw == 0x447B:
                p1 = struct.unpack_from("<H", img, scan_va - 4 - AVCAM_BASE)[0]
                p2 = struct.unpack_from("<H", img, scan_va - 2 - AVCAM_BASE)[0]
                if (p1 & 0xFF00) == 0x4B00 and (p2 & 0xFF00) == 0x4A00:
                    g1 = struct.unpack_from(
                        "<i", img, ((scan_va - 4 + 4) & ~3) + (p1 & 0xFF) * 4 - AVCAM_BASE
                    )[0]
                    g2 = struct.unpack_from(
                        "<i", img, ((scan_va - 2 + 4) & ~3) + (p2 & 0xFF) * 4 - AVCAM_BASE
                    )[0]
                    gaddr = ((scan_va + 4) + g1 + g2) & 0xFFFFFFFF
                    if 0x64400000 <= gaddr < 0x645ACE98:
                        bslot = struct.unpack("<I", bytes(mu.mem_read(gaddr, 4)))[0]
                        if 0x64040000 <= bslot < 0x64400000:
                            if struct.unpack("<I", bytes(mu.mem_read(bslot, 4)))[0] == 0:
                                mu.mem_write(bslot, struct.pack("<I", s84_cell))

        call_fn(0x6378D490 | 1, 0x641E42A4)
        mu.mem_write(0x641E42A4, struct.pack("<I", 0x644FB4A0))
        mu.mem_write(0x641E53D0, struct.pack("<2048H", *([0x100] * 2048)))
        f_7f0c = (
            (0x63B37F0E + 4)
            + struct.unpack_from("<i", img, ((0x63B37F0C + 4) & ~3) + 4 - AVCAM_BASE)[0]
        ) & 0xFFFFFFFF
        mu.mem_write(f_7f0c, b"\x01")
        mu.mem_write(0x64499865 + 0x10, b"\x01")

        cam_ctx = SCRATCH + 0x160000
        wide_sub = SCRATCH + 0x30000
        self_node = SCRATCH + 0x2C000
        cstr_ok = SCRATCH + 0x70200
        str_zero = SCRATCH + 0x70000
        argv_16 = SCRATCH + 0x70100
        mu.mem_write(str_zero, b"0\x00\x00\x00")
        mu.mem_write(cstr_ok, b"OK\x00\x00")
        mu.mem_write(argv_16, struct.pack("<16I", *([str_zero] * 16)))
        wide_bytes = struct.pack("<64I", *([wide_sub] * 64)) + struct.pack(
            "<32640H", *([0x10] * 32640)
        )
        mu.mem_write(wide_sub, wide_bytes)
        mu.mem_write(0x641F3B2C, struct.pack("<I", cam_ctx))

        base_cpsr = mu.reg_read(UC_ARM_REG_CPSR) & 0x00FFFFFF
        ret_base = 0x01FF8000
        sp_v = 0x01F1BF00
        tail_zero = b"\x00" * 0x8FC0
        arg_sets = (
            (b0, 0, 0, 0),
            (b0, 1, 1, 1),
            (b0, b1, 0, 0),
            (b0, b1, b2, b2),
            (0, b1, b2, b2),
            (b0, 0, b2, b2),
            (b0, b1, 0, b2),
            (0, 0, 0, 0),
            (1, b1, 0, 0),
            (3, argv_16, 0, 0),
            (b0, 1, b2, b2),
            (1, 0, 0, 0),
        )

        dirty_pages: dict[int, bytes] = {}
        tracking = [False]

        def _on_write(
            uc: Uc, _access: int, address: int, size: int, _value: int, _user: object
        ) -> None:
            if not tracking[0]:
                return
            p0 = address & ~0xFFF
            p1 = (address + max(size, 1) - 1) & ~0xFFF
            for pg in range(p0, p1 + 0x1000, 0x1000):
                if pg not in dirty_pages:
                    try:
                        dirty_pages[pg] = bytes(uc.mem_read(pg, 0x1000))
                    except UcError:
                        pass

        write_hook = mu.hook_add(UC_HOOK_MEM_WRITE, _on_write)

        def rollback() -> None:
            tracking[0] = False
            for pg, orig in dirty_pages.items():
                mu.mem_write(pg, orig)
            dirty_pages.clear()

        def setup_buffers(vt_val: int, tm: int) -> None:
            vt_def = vt_val if vt_val else 0x644E33C8
            mu.mem_write(
                self_node,
                struct.pack("<8I", self_node, cstr_ok, 0, 0, *([self_node] * 4)) + b"\x00" * 0x3E0,
            )
            mu.mem_write(
                cam_ctx,
                struct.pack("<8I", vt_def, cam_ctx, vt_def, 0, *([0] * 4)) + b"\x00" * 0xFFE0,
            )
            mu.mem_write(cam_ctx + 0x6618, struct.pack("<I", out_sink))
            mu.mem_write(cam_ctx + 0x6678, struct.pack("<3I", wide_sub, wide_sub, wide_sub))
            mu.mem_write(cam_ctx + 0x6680, struct.pack("<I", wide_sub))
            mu.mem_write(cam_ctx + 0x6C00, struct.pack("<128H", *([16] * 128)))
            mu.mem_write(out_sink, b"\x00" * 0x400)
            if tm == 0:
                w_head = vt_val if vt_val else 0
                mu.mem_write(b0, struct.pack("<16I", w_head, b1, b2, 0, *([0] * 12)) + tail_zero)
                mu.mem_write(b1, struct.pack("<16I", w_head, b2, b0, 0, *([0] * 12)) + tail_zero)
                mu.mem_write(b2, struct.pack("<16I", vt_def, b1, b0, 0, *([0] * 12)) + tail_zero)
                mu.mem_write(sp_v, struct.pack("<32I", *([b2] * 32)))
            elif tm == 2:
                mu.mem_write(
                    b0,
                    struct.pack(
                        "<16I",
                        cam_ctx,
                        cam_ctx,
                        cam_ctx,
                        cam_ctx,
                        0,
                        0,
                        out_sink,
                        0,
                        cam_ctx,
                        out_sink,
                        out_sink,
                        0,
                        0,
                        0,
                        0,
                        0,
                    )
                    + tail_zero,
                )
                mu.mem_write(b0 + 0x4C, struct.pack("<I", out_sink))
                mu.mem_write(b0 + 0x58, struct.pack("<II", out_sink, 0))
                mu.mem_write(b0 + 0x64, struct.pack("<I", out_sink))
                mu.mem_write(b0 + 0x8C, struct.pack("<I", cam_ctx))
                mu.mem_write(b0 + 0xBC, struct.pack("<I", out_sink))
                mu.mem_write(b0 + 0x108, struct.pack("<II", out_sink, 0))
                mu.mem_write(b0 + 0xE70, b"\x01")
                mu.mem_write(
                    b1, struct.pack("<16I", vt_def, 1, b0, cam_ctx, *([0] * 12)) + tail_zero
                )
                mu.mem_write(
                    b2, struct.pack("<16I", vt_def, cam_ctx, 0, 0, *([0] * 12)) + tail_zero
                )
                mu.mem_write(sp_v, b"\x00" * 0x100)
            elif tm == 5:
                mu.mem_write(
                    b0,
                    struct.pack("<4I", self_node, self_node, self_node, cam_ctx) + b"\x00" * 0x9030,
                )
                mu.mem_write(b0 + 0x28, struct.pack("<I", out_sink))
                mu.mem_write(b0 + 0x58, struct.pack("<II", out_sink, 0))
                mu.mem_write(b0 + 0x8C, struct.pack("<I", cam_ctx))
                mu.mem_write(b0 + 0xE70, b"\x01")
                mu.mem_write(
                    b1,
                    struct.pack("<4I", self_node, self_node, self_node, cam_ctx) + b"\x00" * 0x9030,
                )
                mu.mem_write(
                    b2, struct.pack("<16I", self_node, cam_ctx, 0, 0, *([0] * 12)) + tail_zero
                )
                mu.mem_write(sp_v, struct.pack("<32I", *([b2] * 32)))

        try:
            for order in (
                sorted(S9R_7BIN_BATCH4_RECIPES),
                sorted(S9R_7BIN_BATCH4_RECIPES, reverse=True),
            ):
                for fva in order:
                    d_off, vt_val, tm, ai, max_cnt = S9R_7BIN_BATCH4_RECIPES[fva]
                    stub_hits.clear()
                    uipc_sends.clear()
                    mu.reg_write(UC_ARM_REG_C13_C0_3, liro_tcb)
                    mu.reg_write(UC_ARM_REG_CPSR, base_cpsr)
                    mu.reg_write(UC_ARM_REG_R12, 0)
                    tracking[0] = True
                    setup_buffers(vt_val, tm)
                    a0, a1, a2, a3 = arg_sets[ai]
                    for r_id, rv_v in zip(
                        (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3),
                        (a0, a1, a2, a3),
                    ):
                        mu.reg_write(r_id, rv_v & 0xFFFFFFFF)
                    for cs_r in CS_REGS:
                        mu.reg_write(cs_r, 0x55AA0000 | cs_r)
                    mu.reg_write(UC_ARM_REG_SP, sp_v)
                    mu.reg_write(UC_ARM_REG_LR, ret_base | 1)
                    try:
                        mu.emu_start((fva + d_off) | 1, ret_base, count=max_cnt)
                        pc_now = mu.reg_read(UC_ARM_REG_PC)
                        sp_now = mu.reg_read(UC_ARM_REG_SP)
                        cs_vals = [mu.reg_read(cs_r) for cs_r in CS_REGS]
                    finally:
                        rollback()
                    self.assertEqual(pc_now, ret_base, f"0x{fva:08x} did not return")
                    self.assertEqual(sp_now, sp_v, f"0x{fva:08x} SP mismatch")
                    self.assertEqual(stub_hits, [], f"0x{fva:08x} hit stub(s): {stub_hits}")
                    for cs_r, cs_v in zip(CS_REGS, cs_vals):
                        self.assertEqual(
                            cs_v,
                            0x55AA0000 | cs_r,
                            f"0x{fva:08x} corrupted callee-saved reg {cs_r}",
                        )
        finally:
            mu.hook_del(write_hook)


if __name__ == "__main__":
    unittest.main()
