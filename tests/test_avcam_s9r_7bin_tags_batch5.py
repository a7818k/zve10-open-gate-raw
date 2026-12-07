"""7-binary linked Unicorn closure of 3 disjoint S9R tags: HS, TOP and WARNING (E7050).

All 14 indexed strings of the three tags (HS 10, TOP 2, WARNING 2) are loaded by 11 consumer
functions of av-cam.bin 90d515cf (ILCE-6400 Ver. 2.00 updater 00016147). Eight are ordinary
functions replayed to their return in the batch-4 VM (av-cam.bin + vmlinux.bin + osal_uipc.ko +
liro.ko + backup.ko + utimer.ko + dmm.ko, ScalarInfra/AudioIp/AedDrv/DfeMgr initializers,
unmodified .data code-pointer tables, 4-KiB COW rollback, AAPCS r4..r11 preserved, forward and
reverse order, stub_hits == []). 0x63a84f7c replays on the live SFRA state machine, including its
genuine allocation-failure retry loop. 0x636d8348 and 0x6376400c are endless task loops: they are
replayed one iteration at a time with messages delivered through the genuine OSAL calls, and their
epilogue is not reached (0x636d8348 ends in liro exd_tsk). Tags ddl_jpeg_analyze_stream_info and
ddl_jpeg_decode (consumer 0x639f5ab4) are NOT promoted: they stay DECOMPILED (see E7050).
"""

from __future__ import annotations

import bisect
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import struct
import subprocess
import unittest

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_MODE_THUMB, UC_PROT_ALL, Uc, UcError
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
EVIDENCE_PATH = REPO_ROOT / "docs" / "evidence" / "7050-avcam-s9r-7bin-tags-batch5.md"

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

S9R_7BIN_TAGS_BATCH5: tuple[str, ...] = ("HS", "TOP", "WARNING")

# Tags examined and deliberately NOT promoted: their only consumer 0x639f5ab4 cannot be replayed.
S9R_7BIN_BATCH5_NOT_PROMOTED: tuple[str, ...] = (
    "ddl_jpeg_analyze_stream_info",
    "ddl_jpeg_decode",
)

# Consumers with their own bounded setup (not in the plain recipe table).
SFRA_WARNING_FN = 0x63A84F7C
TASK_LOOP_FNS: tuple[int, ...] = (0x636D8348, 0x6376400C)

UNMODIFIED_DATA_TABLES_E7050: tuple[int, ...] = (
    0x644E33C8,
    0x644E6370,
    0x644F8748,
    0x644FB4A0,
)

# (add-pc VA, ldr VA, consumer function, string VA, tag) of every load site of the 14 strings (whole-image PIC scan).
TAG_SITES: tuple[tuple[int, int, int, int, str], ...] = (
    (0x636D826A, 0x636D8266, 0x636D8248, 0x63ECFA0D, "HS"),
    (0x636D82A2, 0x636D829E, 0x636D8280, 0x63ECFA32, "HS"),
    (0x636D82F2, 0x636D82F0, 0x636D82B8, 0x63ECFA32, "HS"),
    (0x636D8374, 0x636D8372, 0x636D8348, 0x63ECFA55, "HS"),
    (0x636D8440, 0x636D843E, 0x636D8348, 0x63ECFA81, "HS"),
    (0x636D8478, 0x636D8476, 0x636D8348, 0x63ECFAA6, "HS"),
    (0x636D84DC, 0x636D84D8, 0x636D8348, 0x63ECFAD3, "HS"),
    (0x636D8518, 0x636D850E, 0x636D8348, 0x63ECFAF3, "HS"),
    (0x636D8554, 0x636D8552, 0x636D8348, 0x63ECFB15, "HS"),
    (0x6375224E, 0x6375224C, 0x63752138, 0x63EE802D, "WARNING"),
    (0x63764020, 0x6376401E, 0x6376400C, 0x63EEBDAB, "TOP"),
    (0x6376477C, 0x6376477A, 0x63764768, 0x63EEBEA8, "TOP"),
    (0x6385C490, 0x6385C48C, 0x6385C454, 0x63F02C89, "HS"),
    (0x6385C6BC, 0x6385C6B8, 0x6385C5CE, 0x63F02CAD, "HS"),
    (0x6385C852, 0x6385C84E, 0x6385C7A6, 0x63F02CAD, "HS"),
    (0x63A84FE8, 0x63A84FE4, 0x63A84F7C, 0x63F616A2, "WARNING"),
)

# Order-independent (entry_delta, vt_data, tail_mode, arg_idx, max_insns) recipes
# for the 8 plain consumer functions of the 3 S9R tags (11 consumers in total, see below).
S9R_7BIN_BATCH5_RECIPES: dict[int, tuple[int, int, int, int, int]] = {
    0x636D8248: (0, 0, 5, 0, 300000),
    0x636D8280: (0, 0, 5, 0, 300000),
    0x636D82B8: (0, 0, 5, 0, 300000),
    0x6385C454: (0, 0, 5, 0, 300000),
    0x6385C5CE: (0, 0, 5, 6, 300000),
    0x6385C7A6: (0, 0, 5, 6, 300000),
    0x63764768: (0, 0, 5, 0, 300000),
    0x63752138: (0, 0, 5, 2, 300000),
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


class TestAvcamS9r7BinTagsBatch5(unittest.TestCase):
    """Offline cleanroom + 7-binary COW-rollback Unicorn verification of 3 S9R tags (E7050)."""

    def test_s9r_3_tags_shard_state_and_evidence_doc(self) -> None:
        self.assertEqual(len(S9R_7BIN_TAGS_BATCH5), 3)
        self.assertEqual(len(S9R_7BIN_BATCH5_RECIPES), 8)
        self.assertEqual(len(S9R_7BIN_BATCH5_RECIPES) + 1 + len(TASK_LOOP_FNS), 11)
        self.assertTrue(EVIDENCE_PATH.is_file(), f"Missing {EVIDENCE_PATH}")
        ev_text = EVIDENCE_PATH.read_text(encoding="utf-8")
        self.assertIn(
            "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e",
            ev_text,
        )
        for needle in ("0x636d8348", "0x6376400c", "0x63a84f7c", "0x639f5ab4", "0x636d855e"):
            self.assertIn(needle, ev_text)

        shard = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
        tag_by_name = {row["tag"]: row for row in shard["items"]["tags"]}
        for tg in S9R_7BIN_TAGS_BATCH5:
            self.assertEqual(tag_by_name[tg]["state"], "SPEC_READY", f"{tg} not SPEC_READY")
            self.assertIn("E7050", tag_by_name[tg]["notes"], f"{tg} missing E7050 citation")
        for tg in S9R_7BIN_BATCH5_NOT_PROMOTED:
            self.assertEqual(tag_by_name[tg]["state"], "DECOMPILED", f"{tg} must stay DECOMPILED")
            self.assertIn("E7050", tag_by_name[tg]["notes"], f"{tg} missing E7050 citation")

    def test_s9r_3_tags_and_11_functions_seven_binary_order_independent(self) -> None:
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
            hashlib.sha256(img).hexdigest(),
            "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e",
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
                    for tg in S9R_7BIN_TAGS_BATCH5
                }
                all_svas = set().union(*tag_str_map.values())
                self.assertEqual(sum(len(v) for v in tag_str_map.values()), 14)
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

            verified_dead: dict[str, set[int]] = {}
            for tg, svas in tag_str_map.items():
                dead = {v for v in svas if not str_to_fns[v]}
                self.assertEqual(dead, verified_dead.get(tg, set()), f"Unexpected dead set in {tg}")
                for dv in dead:
                    self.assertEqual(img.find(struct.pack("<I", dv)), -1)
                    self.assertEqual(img.find(struct.pack(">I", dv)), -1)
            discovered = set().union(*(str_to_fns[v] for v in all_svas))
            self.assertEqual(
                discovered,
                set(S9R_7BIN_BATCH5_RECIPES) | {SFRA_WARNING_FN, *TASK_LOOP_FNS},
            )

        mu, call_fn, _uipc_fns, stub_hits, uipc_sends, _uipc_reg = helper._build_seven_binary_vm()

        for vt in UNMODIFIED_DATA_TABLES_E7050:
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
        _orig_mem_write = mu.mem_write

        def _tracked_mem_write(address: int, data: bytes) -> None:
            # Writes made by Python-implemented VM services (kmalloc/vfs/uipc hooks, buffer setup) never
            # raise UC_HOOK_MEM_WRITE, so snapshot their pages here and the rollback restores them too.
            if tracking[0]:
                p0 = address & ~0xFFF
                p1 = (address + max(len(data), 1) - 1) & ~0xFFF
                for pg in range(p0, p1 + 0x1000, 0x1000):
                    if pg not in dirty_pages:
                        try:
                            dirty_pages[pg] = bytes(mu.mem_read(pg, 0x1000))
                        except UcError:
                            pass
            _orig_mem_write(address, data)

        mu.mem_write = _tracked_mem_write
        site_adds = {row[0] for row in TAG_SITES}
        plain_site_hits: dict[int, int] = {}

        plain_entry_hits: dict[int, int] = {}

        def _on_site(_uc: Uc, address: int, _size: int, _user: object) -> None:
            if address in site_adds:
                plain_site_hits[address] = plain_site_hits.get(address, 0) + 1
            elif address in S9R_7BIN_BATCH5_RECIPES:
                plain_entry_hits[address] = plain_entry_hits.get(address, 0) + 1

        site_hook = mu.hook_add(UC_HOOK_CODE, _on_site)

        def rollback() -> None:
            tracking[0] = False
            for pg, orig in dirty_pages.items():
                _orig_mem_write(pg, orig)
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
                sorted(S9R_7BIN_BATCH5_RECIPES),
                sorted(S9R_7BIN_BATCH5_RECIPES, reverse=True),
            ):
                for fva in order:
                    d_off, vt_val, tm, ai, max_cnt = S9R_7BIN_BATCH5_RECIPES[fva]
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
            # --- 0x63a84f7c ([SFRA][WARNING] MEMORY SHORTAGE) replay on the live SFRA state machine ---
            # Needs (already defined earlier in this test method, as in the E7048 test): mu, call_fn, stub_hits, uipc_sends, SCRATCH, sp_v, ret_base,
            # base_cpsr, liro_tcb, CS_REGS, tracking, rollback, struct, UcError and the UC_ARM_REG_* constants used below.
            def _u16(a): return struct.unpack("<H", bytes(mu.mem_read(a, 2)))[0]
            def _u32(a): return struct.unpack("<I", bytes(mu.mem_read(a, 4)))[0]

            def replay_sfra_warning_0x63a84f7c(mode: int, exhaust: bool, width: int = 640):
                sfra_ctx = 0x643A64B0   # live SFRA state-machine object (vtable 0x645007b0), constructed by the VM boot
                st_alloc = 0x643A7080   # live state singleton, vtable 0x645007f8 whose slot 2 is 0x63a84f7d
                assert _u32(sfra_ctx) == 0x645007B0 and _u32(st_alloc) == 0x645007F8
                tracking[0] = True      # every setup write below is rolled back with the run
                # (1) input SDS at sfra_ctx+0x78 (same construction as the S2D test for 0x63A84F7C)
                d78 = sfra_ctx + 0x78
                sec_ids = (0, 1, 2, 4, 5, 6, 0x12)
                assert call_fn(0x63A7D558 | 1, 0xE0B00, 0x1000, d78, 0) == 0
                assert call_fn(0x63A7D5D8 | 1, 0xE0B00, _u16(d78 + 4), d78) == 0
                in_va = call_fn(0x63C01D7C | 1, _u32(d78 + 0xC), 0x10, 2)
                mu.mem_write(in_va, b"\x00" * 0x900)
                mu.mem_write(in_va + 0x0C, struct.pack("<II", len(sec_ids), 0x20))
                for idx, sid in enumerate(sec_ids):
                    mu.mem_write(in_va + 0x20 + idx * 0x10, struct.pack("<IIII", sid, 0x100 + idx * 0x100, 0x100, 0))
                call_fn(0x63A7D660 | 1, d78)
                # (2) genuine start method 0x63a84378 (ctx vtable slot 6), stopped before its state dispatch at 0x63a8452e;
                #     the message payload carries mode (payload+0xa -> ctx+0x2a) and the handle of a real DMM 0x272 block
                #     (payload+0x3c -> ctx+0x368 -> re-acquired into ctx+0x164 by 0x63a7d6b0).
                tmp_desc = SCRATCH + 0x26100
                mu.mem_write(tmp_desc, b"\x00" * 0x20)
                assert call_fn(0x63A7D834 | 1, 0x272, 0, tmp_desc) == 0
                payload = bytearray(0x58)
                payload[0xA] = mode
                struct.pack_into("<H", payload, 0x3C, _u16(tmp_desc + 4))
                msg = SCRATCH + 0x26200
                mu.mem_write(msg, b"\x00" * 8 + bytes(payload))
                mu.reg_write(UC_ARM_REG_CPSR, base_cpsr)
                mu.reg_write(UC_ARM_REG_R0, sfra_ctx); mu.reg_write(UC_ARM_REG_R1, msg)
                mu.reg_write(UC_ARM_REG_SP, sp_v); mu.reg_write(UC_ARM_REG_LR, ret_base | 1)
                mu.emu_start(0x63A84378 | 1, 0x63A8452E, count=2_000_000)
                assert mu.reg_read(UC_ARM_REG_PC) == 0x63A8452E and _u32(sfra_ctx + 4) == 0x643A7084
                # (3) the part of predecessor state 0x63a85114 that 0x63a84f7c consumes: width -> ctx+0x3f0 and the
                #     0x273/0x2de DMM block in ctx+0x114 (same allocator call and same block-id rule as 0x63a85222..0x63a8525a)
                blk = 0x2DE if width > 0x400 else 0x273
                mu.mem_write(sfra_ctx + 0x3F0, struct.pack("<I", width))
                assert call_fn(0x63A7D834 | 1, blk, 0, sfra_ctx + 0x114) == 0
                # (4) optional: genuinely exhaust the DmmConfig pool of that block id (0x273 has 4 blocks, 0x2de has 6),
                #     so the mode-1 allocation in 0x63a84f7c really fails -> retry loop -> WARNING site 0x63a84fe8
                if exhaust:
                    i = 0
                    while True:
                        d = SCRATCH + 0x26400 + i * 0x20
                        mu.mem_write(d, b"\x00" * 0x20)
                        if call_fn(0x63A7D834 | 1, blk, 0, d) != 0:
                            break
                        i += 1
                mu.mem_write(0x01F1BF00, b"\x00" * 0x100)
                # (5) the replay itself
                stub_hits.clear(); uipc_sends.clear()
                mu.reg_write(UC_ARM_REG_C13_C0_3, liro_tcb)
                mu.reg_write(UC_ARM_REG_CPSR, base_cpsr)
                mu.reg_write(UC_ARM_REG_R12, 0)
                mu.reg_write(UC_ARM_REG_R0, st_alloc); mu.reg_write(UC_ARM_REG_R1, sfra_ctx)
                mu.reg_write(UC_ARM_REG_R2, 0); mu.reg_write(UC_ARM_REG_R3, 0)
                for cs_r in CS_REGS:
                    mu.reg_write(cs_r, 0x55AA0000 | cs_r)
                mu.reg_write(UC_ARM_REG_SP, sp_v)
                mu.reg_write(UC_ARM_REG_LR, ret_base | 1)
                try:
                    mu.emu_start(0x63A84F7C | 1, ret_base, count=40_000_000)
                    ok = (mu.reg_read(UC_ARM_REG_PC) == ret_base and mu.reg_read(UC_ARM_REG_SP) == sp_v
                          and not stub_hits and all(mu.reg_read(r) == (0x55AA0000 | r) for r in CS_REGS))
                    r0v, st_after = mu.reg_read(UC_ARM_REG_R0), _u32(sfra_ctx + 4)
                finally:
                    rollback()
                return ok, r0v, st_after

            plain_hits_snapshot = dict(plain_site_hits)
            mu.hook_del(site_hook)
            # The hook saw every plain consumer start (twice: ascending and descending) ...
            self.assertEqual(
                plain_entry_hits, {fva: 2 for fva in S9R_7BIN_BATCH5_RECIPES}, "coverage hook missed an entry"
            )
            # ... and none of their string-load sites: all eight sit on error/log branches that the
            # genuine services do not take. Those sites are decoded statically (E7050), not executed.
            self.assertEqual(plain_hits_snapshot, {})
            # --- 0x63a84f7c: mode 0, mode 1, and mode 1 with the DMM pool genuinely exhausted ---
            sfra_runs = []
            for _mode, _exh in ((0, False), (1, False), (1, True), (0, False)):
                _w_hits: dict[int, int] = {}

                def _w_site(_uc: Uc, address: int, _size: int, _user: object, _h=_w_hits) -> None:
                    if address in (0x63A84FE4, 0x63A84FE8):
                        _h[address] = _h.get(address, 0) + 1

                _wh = mu.hook_add(UC_HOOK_CODE, _w_site, begin=0x63A84F7C, end=0x63A85100)
                try:
                    _ok, _r0, _st = replay_sfra_warning_0x63a84f7c(_mode, _exh)
                finally:
                    mu.hook_del(_wh)
                self.assertTrue(_ok, f"0x63a84f7c mode={_mode} exhaust={_exh} did not replay cleanly")
                self.assertEqual(_r0, 0x8000 if _exh else 0)
                self.assertEqual(_st, 0x643A7084 if _exh else 0x643A707C)
                self.assertEqual(bool(_w_hits), _exh, f"WARNING site coverage mismatch for exhaust={_exh}")
                sfra_runs.append((_mode, _exh, _r0, dict(_w_hits)))
            print("SFRA 0x63a84f7c runs", [(m, e, hex(r), {hex(k): v for k, v in h.items()}) for m, e, r, h in sfra_runs])
            print("plain-loop site hits", {hex(k): v for k, v in sorted(plain_hits_snapshot.items())})

            # ---- bounded per-iteration replay of the task loops 0x636d8348 ([SYSV][HS]) and 0x6376400c ([TOP]) ----
            from unicorn import UC_HOOK_CODE as _UHC
            HS_SITES = {0x636D8372: 0x63ECFA55, 0x636D843E: 0x63ECFA81, 0x636D8476: 0x63ECFAA6,
                        0x636D84D8: 0x63ECFAD3, 0x636D850E: 0x63ECFAF3, 0x636D8552: 0x63ECFB15}
            TOP_SITES = {0x6376401E: 0x63EEBDAB}
            _ic = [0]; _hits: list[int] = []
            def _cnt(uc, a, _s, _u):
                _ic[0] += 1
                if a in HS_SITES or a in TOP_SITES:
                    _hits.append(a)
            _ch = mu.hook_add(_UHC, _cnt)
            _box = SCRATCH + 0x7F000
            _sp0 = 0x01F19F00   # task stack; call_fn() uses 0x01F1BF00, so frames never overlap

            def _queue(qid: int, payload: bytes) -> int:
                # genuine OSAL path: get message buffer from the queue's pool, fill it, send it.
                # call_fn() clobbers r0-r3/SP/LR/CPSR, so the paused task's CPU context is saved and restored.
                ctx = mu.context_save()
                self.assertEqual(call_fn(0x635DD4AC | 1, qid, _box, 32, 0), 0)
                mp = struct.unpack("<I", bytes(mu.mem_read(_box, 4)))[0]
                mu.mem_write(mp, payload + bytes(32 - len(payload)))
                self.assertEqual(call_fn(0x635DD3E8 | 1, qid, mp), 0)
                mu.context_restore(ctx)
                return mp

            def _run(begin: int, until: int, count: int = 5_000_000) -> None:
                # Unicorn caches translated blocks across emu_start; a stale block would ignore a new `until`
                mu.ctl_remove_cache(begin & ~0xFFF, (begin & ~0xFFF) + 0x2000)
                mu.emu_start(begin | 1, until, count=count)

            def _enter(fva: int) -> None:
                stub_hits.clear()
                for r in CS_REGS:
                    mu.reg_write(r, 0x55AA0000 | r)
                mu.reg_write(UC_ARM_REG_SP, _sp0)
                mu.reg_write(UC_ARM_REG_LR, ret_base | 1)

            results = []

            # ===== 0x6376400c [TOP] task loop, queue 0x000b047e, loop head 0x63764016 =====
            TOP_LOOP = 0x63764016
            def _top_iter() -> tuple[int, list[int]]:
                _ic[0] = 0; _hits.clear()
                _run(TOP_LOOP, TOP_LOOP + 2, count=1)              # 'add r0, sp, #0x1c' (begin != until)
                _run(TOP_LOOP + 2, TOP_LOOP)                       # rest of one iteration back to the loop head
                self.assertEqual(mu.reg_read(UC_ARM_REG_PC), TOP_LOOP)
                self.assertEqual(mu.reg_read(UC_ARM_REG_SP), _sp0 - 0x48)   # 9-reg push + sub sp,#0x24
                self.assertEqual(stub_hits, [])
                return _ic[0], list(_hits)

            _enter(0x6376400C)
            _ic[0] = 0
            _run(0x6376400C, TOP_LOOP, count=100)                  # prologue only
            self.assertEqual(mu.reg_read(UC_ARM_REG_SP), _sp0 - 0x48)
            # (a) empty queue: genuine osal_rcv_msg_tmo(-1) returns OSAL_E_TMOUT (0xfffffc03) in the single-threaded VM
            results.append(("TOP empty-queue receive error",) + _top_iter())
            self.assertEqual(results[-1][2], [0x6376401E])
            # (b) genuinely delivered messages: bytes [category, sub, index]
            for pl in (b"\x02\x00\x00", b"\x00\x00\x00", b"\x00\x01\x00", b"\x01\x00\x00", b"\x01\x01\x00", b"\x00\x00\x09"):
                _queue(0x000B047E, pl)
                results.append(("TOP msg " + pl.hex(),) + _top_iter())
                self.assertEqual(results[-1][2], [])

            # ===== 0x636d8348 [SYSV][HS] task loop, queue 0x00c20219, loop decision point 0x636d855e =====
            HS_STOP = 0x636D855E
            HS_SCEN = (
                (b"", (1, 0x000B047E, 0x77)),    # register subscriber = TOP queue
                (b"", (0,)),                     # broadcast -> genuine send to 0x000b047e succeeds
                (b"", (2, 0x000B047E)),          # unregister
                (b"", (1, 0x00C2FFFF, 0x77)),    # register a queue id OSAL does not know
                (b"", (0,)),                     # broadcast -> genuine OSAL alloc failure -> site 0x636d8476
                (b"", (2, 0x00C2FFFF)),          # unregister
                (b"", (4,)),                     # out-of-range command (bhi.w 0x636d8536)
                (b"", (3,)),                     # shutdown: r4 = 1, loop exits
            )
            for _, m in HS_SCEN:
                _queue(0x00C20219, struct.pack("<8I", *(list(m) + [0] * 8)[:8]))
            _enter(0x636D8348)
            begin = 0x636D8348
            for _, m in HS_SCEN:
                _ic[0] = 0; _hits.clear()
                if begin == HS_STOP:
                    _run(HS_STOP, 0x636D8362, count=2)            # cmp r4,#0 ; beq.w 0x636d8362
                    self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x636D8362)
                    begin = 0x636D8362
                _run(begin, HS_STOP)
                self.assertEqual(mu.reg_read(UC_ARM_REG_PC), HS_STOP)
                self.assertEqual(mu.reg_read(UC_ARM_REG_SP), _sp0 - 0x50)   # 6-reg push + sub sp,#0x38
                self.assertEqual(stub_hits, [])
                self.assertEqual(mu.reg_read(UC_ARM_REG_R4), 1 if m[0] == 3 else 0)
                for r in CS_REGS[5:]:                                       # r9..r11 untouched by this function
                    self.assertEqual(mu.reg_read(r), 0x55AA0000 | r)
                results.append(("HS cmd %r" % (m,), _ic[0], list(_hits)))
                begin = HS_STOP
            # shutdown tail: 0x636d7f90, 0x635dd3b0, then stop at the bl to 0x635dcd70 (-> liro exd_tsk, never returns)
            _ic[0] = 0; _hits.clear()
            _run(HS_STOP, 0x636D8572)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x636D8572)
            self.assertEqual(mu.reg_read(UC_ARM_REG_SP), _sp0 - 0x50)
            self.assertEqual(stub_hits, [])
            results.append(("HS shutdown tail to 0x636d8572", _ic[0], list(_hits)))
            # The cmd-0 broadcast genuinely reached the TOP queue: receive it there (0x1c-byte HS descriptor) and free it,
            # which also leaves queue 0x000b047e empty so the TOP and HS blocks are order-independent.
            self.assertEqual(call_fn(0x635DD43C | 1, 0x000B047E, _box, 0), 0)
            _bm = struct.unpack("<I", bytes(mu.mem_read(_box, 4)))[0]
            print("HS->TOP broadcast payload", bytes(mu.mem_read(_bm, 0x1C)).hex())
            self.assertEqual(call_fn(0x635DD4C8 | 1, 0x000B047E, _bm), 0)
            self.assertNotEqual(call_fn(0x635DD43C | 1, 0x000B047E, _box, 0), 0)   # now empty
            mu.hook_del(_ch)
            for row in results:
                print("%-40s insns=%7d sites=%s" % (row[0], row[1], [hex(a) for a in row[2]]))
            self.assertEqual(
                [row[2] for row in results if row[0].startswith("HS")],
                [[0x636D84D8], [], [0x636D850E], [0x636D84D8], [0x636D8476], [0x636D850E], [], [], []],
            )
            self.assertEqual(
                [row[2] for row in results if row[0].startswith("TOP")], [[0x6376401E]] + [[]] * 6
            )
        finally:
            mu.hook_del(write_hook)
            mu.mem_write = _orig_mem_write


if __name__ == "__main__":
    unittest.main()
