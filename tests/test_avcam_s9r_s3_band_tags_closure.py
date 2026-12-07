"""Verification of 40 Slot-3-band (0x63900000..0x63aa0000) S9R tags (E5011).

Proves via whole-image Thumb-2 PIC census and 7-binary linked Unicorn execution
(av-cam.bin + vmlinux.bin + osal_uipc.ko + liro.ko + backup.ko + utimer.ko +
dmm.ko) with zero synthetic C++ vtables and zero synthesized callee returns
(stub_hits == []) that all 83 unique consumer functions across 40 Slot-3-band
tags in docs/avcam-map/shards/S9R_residue.json execute cleanly end-to-end.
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
    UC_ARM_REG_SP,
)

from tests.test_avcam_s2d_seven_binary_tags_and_contracts import SCRATCH

AVCAM_BASE = 0x635C6000
REPO_ROOT = Path(__file__).resolve().parents[1]
SHARD_PATH = REPO_ROOT / "docs" / "avcam-map" / "shards" / "S9R_residue.json"
EVIDENCE_PATH = REPO_ROOT / "docs" / "evidence" / "5011-avcam-9r-s3-band-tags-closure.md"

PURE_S3_S9R_TAGS: tuple[str, ...] = (
    "ABB",
    "ACTSENS_R_I",
    "AVC_DEC_TASK",
    "Async",
    "BUF",
    "CTRLIF",
    "CTRLJPGDEC",
    "CTRLJPGENC",
    "DEC",
    "DST_BASE",
    "DST_NORMAL",
    "GET_HW_LOG",
    "IMLCMNSTATE",
    "LGA",
    "LIB_VFC",
    "MC",
    "NG",
    "NLAP",
    "NORMAL",
    "NOTIFY",
    "OPTION",
    "PROXYPin",
    "QoS",
    "SetRswConfigExecGard",
    "Sync",
    "TSKCORE",
    "VFX",
    "WARN",
    "YC",
    "ZNR_EE",
    "ddl_jpeg_close",
    "ddl_jpeg_decode_sync",
    "ddl_jpeg_open",
    "ddl_jpeg_sort_close",
    "ddl_jpeg_sort_open",
    "dummy",
    "osal_snd_msg",
    "osal_try_valloc_msg",
    "port",
    "set_avcon_info",
)

EXPECTED_DEAD_STRINGS: dict[str, tuple[int, ...]] = {
    "CTRLJPGDEC": (0x63F59E7B,),
    "CTRLJPGENC": (0x63F5A134,),
    "NLAP": (0x63F24E57, 0x63F24EA7, 0x63F24ED3),
    "YC": (0x63F24E57, 0x63F24EA7, 0x63F24ED3),
}

# Deterministic (entry_delta, tail_mode, arg_idx) recipes for all 83 unique
# Slot-3-band consumer functions across the 40 tags (zero synthetic vtables).
S3_S9R_RECIPES: dict[int, tuple[int, int, int]] = {
    0x6392ADD4: (0, 0, 0),
    0x6396DC54: (0, 0, 0),
    0x6396DEFC: (0, 0, 0),
    0x639752A2: (0, 0, 1),
    0x639B1254: (0, 0, 2),
    0x639BD6F4: (0, 0, 4),
    0x639BD858: (0, 0, 4),
    0x639BD964: (0, 0, 0),
    0x639BE6A4: (0, 0, 9),
    0x639C8AF8: (0, 0, 0),
    0x639C9FC4: (0, 0, 0),
    0x639CE2A0: (0, 0, 0),
    0x639D3E04: (0, 0, 0),
    0x639D4E94: (0, 0, 0),
    0x639D4F2C: (0, 0, 0),
    0x639D4FC4: (0, 0, 0),
    0x639D5018: (0, 0, 0),
    0x639D506A: (0, 0, 0),
    0x639D5140: (0, 0, 5),
    0x639D5226: (0, 0, 5),
    0x639D790A: (0, 0, 3),
    0x639D7D50: (0, 0, 4),
    0x639D8DE8: (0, 0, 0),
    0x639D8EFC: (0, 0, 0),
    0x639D90C4: (0, 0, 0),
    0x639DEF54: (0, 0, 0),
    0x639DEF98: (0, 0, 0),
    0x639DEFC8: (0, 0, 0),
    0x639DF018: (0, 0, 0),
    0x639DF0D8: (0, 0, 0),
    0x639DF204: (0, 0, 0),
    0x639DF414: (0, 0, 0),
    0x639DFDF6: (0, 0, 0),
    0x639DFFAC: (0, 0, 5),
    0x639E09D8: (0, 0, 0),
    0x639E0D8A: (0, 0, 0),
    0x639E2A84: (0, 0, 0),
    0x639E9152: (0, 0, 6),
    0x639EEAD8: (0, 0, 0),
    0x639EECCC: (0, 0, 0),
    0x639EF428: (0, 0, 0),
    0x639F5714: (0, 0, 0),
    0x639F576C: (0, 0, 0),
    0x639F5794: (0, 0, 0),
    0x639F5D70: (0, 0, 0),
    0x639F5E08: (0, 0, 0),
    0x639F6108: (0, 0, 6),
    0x639F61A4: (0, 0, 8),
    0x63A008AC: (0, 0, 0),
    0x63A00918: (0, 0, 0),
    0x63A00CF0: (0, 0, 0),
    0x63A00D32: (0, 0, 3),
    0x63A00DA4: (0, 0, 0),
    0x63A00DEC: (0, 0, 0),
    0x63A00E1A: (0, 0, 0),
    0x63A00E60: (0, 0, 0),
    0x63A00EFC: (0, 0, 3),
    0x63A01040: (0, 0, 0),
    0x63A010E4: (0, 0, 0),
    0x63A01126: (0, 0, 3),
    0x63A01198: (0, 0, 0),
    0x63A011E0: (0, 0, 0),
    0x63A0120E: (0, 0, 0),
    0x63A01254: (0, 0, 0),
    0x63A012F0: (0, 0, 3),
    0x63A013E0: (0, 0, 0),
    0x63A01888: (0, 0, 99),
    0x63A01C8E: (0, 0, 2),
    0x63A01D70: (0, 0, 0),
    0x63A20BA0: (0, 0, 3),
    0x63A2155C: (0, 0, 0),
    0x63A218BC: (0, 0, 0),
    0x63A615F2: (0, 0, 9),
    0x63A616F2: (0, 0, 9),
    0x63A7E914: (0, 0, 0),
    0x63A82624: (0, 0, 0),
    0x63A82698: (0, 0, 0),
    0x63A82708: (0, 0, 0),
    0x63A82740: (0, 0, 98),
    0x63A82E88: (0, 0, 0),
    0x63A82FA4: (0, 0, 0),
    0x63A83010: (0, 0, 0),
    0x63A8470C: (0, 0, 0),
}


def _find_sqlite_db() -> Path | None:
    candidates = [
        REPO_ROOT / "artifacts" / "analysis" / "avcam-map" / "avcam_map.sqlite",
    ]
    for parent in REPO_ROOT.parents:
        candidates.append(
            parent
            / "OneDrive - Microsoft"
            / "Documents"
            / "VSCode Repos"
            / "sony-a6400-research"
            / "artifacts"
            / "analysis"
            / "avcam-map"
            / "avcam_map.sqlite"
        )
    main_wt = Path(
        r"C:\Users\scosmiuc\OneDrive - Microsoft\Documents\VSCode Repos"
        r"\sony-a6400-research\artifacts\analysis\avcam-map\avcam_map.sqlite"
    )
    candidates.append(main_wt)
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


class TestAvcamS9rS3BandTagsClosure(unittest.TestCase):
    """Offline cleanroom + 7-binary Unicorn verification for E5011."""

    def test_s9r_s3_band_40_tags_shard_state_and_evidence_doc(self) -> None:
        self.assertEqual(len(PURE_S3_S9R_TAGS), 40)
        self.assertEqual(len(S3_S9R_RECIPES), 83)
        self.assertTrue(all(0x63900000 <= va < 0x63AA0000 for va in S3_S9R_RECIPES))
        self.assertTrue(EVIDENCE_PATH.is_file(), f"Missing {EVIDENCE_PATH}")
        ev_text = EVIDENCE_PATH.read_text(encoding="utf-8")
        self.assertIn("90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e", ev_text)
        self.assertIn("0xB6000000", ev_text)

        shard = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
        tag_by_name = {row["tag"]: row for row in shard["items"]["tags"]}
        for tg in PURE_S3_S9R_TAGS:
            self.assertIn(tg, tag_by_name)
            self.assertEqual(tag_by_name[tg]["state"], "SPEC_READY", f"{tg} not SPEC_READY")
            self.assertIn("E5011", tag_by_name[tg]["notes"], f"{tg} missing E5011 citation")
        # Dev-board CLI test tags stay DECOMPILED (hardcoded 0xB6000000 > 0x8FFFFFFF):
        for dev_tg in ("ddl_jpeg_analyze_stream_info", "ddl_jpeg_decode"):
            self.assertEqual(tag_by_name[dev_tg]["state"], "DECOMPILED")

    def test_constructed_set_rsw_config_and_avc_dec_channel_contracts(self) -> None:
        """Offline CI byte-exact fixture check for 0x639e9150 and 0x63d620a2/0x63d62086."""
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x639E9000, 0x2000, UC_PROT_ALL)
        mu.mem_map(0x63D62000, 0x1000, UC_PROT_ALL)
        mu.mem_map(0x01F18000, 0x4000, UC_PROT_ALL)
        # 0x63d62086: movs r3, #0; str r3, [r0, #4]; bx lr
        # 0x63d620a2: cbnz r1, +4; add.w r0, r0, #0x288; bx lr; movs r0, #0; bx lr
        mu.mem_write(0x63D62086, bytes.fromhex("002343607047"))
        mu.mem_write(0x63D620A2, bytes.fromhex("11b900f52270704700207047"))

        base_buf = 0x01F19000
        mu.mem_write(base_buf + 0x28C, struct.pack("<I", 0xDEADBEEF))
        mu.reg_write(UC_ARM_REG_R0, base_buf)
        mu.reg_write(UC_ARM_REG_R1, 0)
        mu.reg_write(UC_ARM_REG_LR, 0x01F18100 | 1)
        mu.emu_start(0x63D620A2 | 1, 0x01F18100, count=32)
        ch0_ptr = mu.reg_read(UC_ARM_REG_R0)
        self.assertEqual(ch0_ptr, base_buf + 0x288)
        mu.reg_write(UC_ARM_REG_LR, 0x01F18100 | 1)
        mu.emu_start(0x63D62086 | 1, 0x01F18100, count=32)
        self.assertEqual(struct.unpack("<I", bytes(mu.mem_read(base_buf + 0x28C, 4)))[0], 0)

        # Nonzero channel returns 0 from 0x63d620a2 and faults writing [0 + 4] in 0x63d62086:
        mu.reg_write(UC_ARM_REG_R0, base_buf)
        mu.reg_write(UC_ARM_REG_R1, 1)
        mu.reg_write(UC_ARM_REG_LR, 0x01F18100 | 1)
        mu.emu_start(0x63D620A2 | 1, 0x01F18100, count=32)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)
        mu.reg_write(UC_ARM_REG_LR, 0x01F18100 | 1)
        with self.assertRaises(UcError):
            mu.emu_start(0x63D62086 | 1, 0x01F18100, count=32)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x63D62088)

    def test_s9r_s3_band_40_tags_and_83_functions_zero_stubs(self) -> None:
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
                    for tg in PURE_S3_S9R_TAGS
                }
            finally:
                con.close()

            all_str_vas = set().union(*tag_str_map.values())
            self.assertEqual(sum(len(v) for v in tag_str_map.values()), 232)
            str_to_fns: dict[int, set[int]] = {v: set() for v in all_str_vas}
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

            discovered_fns: set[int] = set()
            for tg, svas in tag_str_map.items():
                dead = tuple(sorted(v for v in svas if not str_to_fns[v]))
                self.assertEqual(dead, EXPECTED_DEAD_STRINGS.get(tg, ()))
                for dv in dead:
                    self.assertEqual(img.find(struct.pack("<I", dv)), -1)
                discovered_fns.update(*(str_to_fns[v] for v in svas))
            self.assertEqual(discovered_fns, set(S3_S9R_RECIPES))

        mu, call_fn, _uipc_fns, stub_hits, _, _ = helper._build_seven_binary_vm()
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
        rc_drv_obj = SCRATCH + 0x190000
        mu.mem_write(rc_drv_obj, struct.pack("<16I", b2, b1, b2, 0, *([0] * 12)))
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

        rc_res_mgr = call_fn(0x63A18E98 | 1)
        rc_node = SCRATCH + 0x24000
        mu.mem_write(rc_node, struct.pack("<I", b2) + b"\x00" * 0x1FC)
        mu.mem_write(rc_node + 0x118, struct.pack("<I", rc_drv_obj))
        mu.mem_write(rc_res_mgr + 0x0C, struct.pack("<I", rc_node))

        parent_iml = SCRATCH + 0x30000
        iml_ch = SCRATCH + 0x58000
        id_ptr = SCRATCH + 0x5F000
        iml_shm = SCRATCH + 0x62000
        iml_sub = SCRATCH + 0x64000
        mu.mem_write(parent_iml, b"\x00" * 0x24000)
        mu.mem_write(iml_ch, b"\x00" * 0x8000)
        mu.mem_write(iml_sub, b"\x01" * 0x100)
        hdr_iml = parent_iml + 0xD9F8 + 4
        mu.mem_write(parent_iml + 0xD9F8, struct.pack("<6I", 0, 0, 0, hdr_iml, hdr_iml, 0))
        mu.mem_write(parent_iml + 0xD96C, struct.pack("<I", iml_ch))
        mu.mem_write(id_ptr, struct.pack("<4I", 0, b0, b0, b2))
        call_fn(0x639E0CE8 | 1, parent_iml, id_ptr)
        iml_obj = parent_iml + 8
        mu.mem_write(iml_shm, struct.pack("<512I", *([0x10994400] * 512)))
        mu.mem_write(0x64370B08 + 0x10, struct.pack("<I", b2))
        mu.mem_write(0x644D1A3C, struct.pack("<II", 0xF3000000, iml_shm))
        mu.mem_write(0xF3000020, struct.pack("<4I", 1, 1, 1, 1))

        got_off_3670 = struct.unpack_from("<I", img, 0x639D3684 - AVCAM_BASE)[0]
        ptr_3670 = struct.unpack_from("<I", bytes(mu.mem_read(0x645A21E4 + got_off_3670, 4)), 0)[0]
        got_off_377c = struct.unpack_from("<I", img, 0x639D3794 - AVCAM_BASE)[0]
        base_377c = 0x639D3780 + 4 + struct.unpack_from("<I", img, 0x639D3790 - AVCAM_BASE)[0]
        ptr_377c = struct.unpack_from("<I", bytes(mu.mem_read(base_377c + got_off_377c, 4)), 0)[0]
        iml_cmn_obj = SCRATCH + 0x29800
        mu.mem_write(iml_cmn_obj, b"\x00" * 0x200)
        mu.mem_write(iml_cmn_obj + 0x90, struct.pack("<I", 0x14200000))
        mu.mem_write(0x74200000, b"\x00" * 0x2000)
        mu.mem_write(0x74200000 + 0xC0 + 8, struct.pack("<I", 0x14200400))

        str_zero = SCRATCH + 0x70000
        empty_cstr = SCRATCH + 0x70010
        std_empty_str = SCRATCH + 0x70020
        argv_16 = SCRATCH + 0x70100
        spec_buf = SCRATCH + 0x70200
        rsw_buf = SCRATCH + 0x70300
        mu.mem_write(str_zero, b"0\x00\x00\x00")
        mu.mem_write(empty_cstr, b"\x00\x00\x00\x00")
        mu.mem_write(std_empty_str, struct.pack("<I", empty_cstr))
        mu.mem_write(argv_16, struct.pack("<16I", *([str_zero] * 16)))

        uipc_snap = bytes(mu.mem_read(0x00104000, 0x2C000))
        vpool_snap = bytes(mu.mem_read(0x00A00000, 0xA0000))
        thread_info_snap = bytes(mu.mem_read(0x01F1A000, 0x40))
        base_cpsr = mu.reg_read(UC_ARM_REG_CPSR) & 0x00FFFFFF
        tail_zero = b"\x00" * 0xAFC0
        tail_b2 = struct.pack("<2032I", *([b2] * 2032)) + b"\x00" * 0x9000
        arg_sets = (
            (b0, b1, b2, b2),
            (b0, b1, 0, b2),
            (0, b1, b2, b2),
            (b0, 0, b2, b2),
            (iml_obj, b1, b2, b2),
            (spec_buf, b1, b2, b2),
            (b0, rsw_buf, b2, b2),
            (99, 0, 0, 0),
            (12, argv_16, 0, 0),
            (parent_iml, std_empty_str, 0, 0),
        )

        # 1. Explicit multi-branch verification of SetRswConfigExecGard (0x639e9150, E2713):
        stub_hits.clear()
        mu.mem_write(rsw_buf, struct.pack("<8I", 2, 0, 0, 0, 0, 0, 0, 0))
        mu.reg_write(UC_ARM_REG_CPSR, base_cpsr)
        self.assertEqual(call_fn(0x639E9150 | 1, b0, rsw_buf, 0, 0, max_insns=200_000), 0)
        mu.mem_write(rsw_buf, struct.pack("<8I", 3, 0, 0, 0, 0, 0, 0, 0))
        mu.reg_write(UC_ARM_REG_CPSR, base_cpsr)
        self.assertEqual(call_fn(0x639E9150 | 1, b0, rsw_buf, 0, 0, max_insns=200_000), 0x1001)
        self.assertEqual(stub_hits, [])

        # 2. Explicit multi-branch verification of AVC_DEC_TASK (0x639dffac, E2721):
        stub_hits.clear()
        mu.mem_write(b2 + 0x28C, struct.pack("<I", 0xCAFEBABE))
        mu.mem_write(spec_buf, struct.pack("<4I", 0, b2, 0, 0))
        mu.reg_write(UC_ARM_REG_CPSR, base_cpsr)
        call_fn(0x639DFFAC | 1, spec_buf, 0, 0, 0, max_insns=200_000)
        self.assertEqual(struct.unpack("<I", bytes(mu.mem_read(b2 + 0x28C, 4)))[0], 0)
        self.assertEqual(stub_hits, [])
        mu.mem_write(spec_buf, struct.pack("<4I", 0, b2, 1, 0))
        mu.reg_write(UC_ARM_REG_CPSR, base_cpsr)
        with self.assertRaises(UcError):
            call_fn(0x639DFFAC | 1, spec_buf, 0, 0, 0, max_insns=200_000)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x63D62088)
        self.assertEqual(stub_hits, [])

        # 3. Explicit multi-branch verification of ddl_jpeg_open (0x63a01c8c: r0 <= 1 vs r0 > 1):
        for ch_arg in (0, 2):
            stub_hits.clear()
            mu.mem_write(0x00104000, uipc_snap)
            mu.mem_write(0x00A00000, vpool_snap)
            mu.reg_write(UC_ARM_REG_CPSR, base_cpsr)
            call_fn(0x63A01C8C | 1, ch_arg, b1, 0, 0, max_insns=200_000)
            self.assertEqual(stub_hits, [])

        # 4. Replay all 83 unique Slot-3-band consumer functions with zero synthetic vtables:
        executed_count = 0
        for fva, (d, tm, ai) in sorted(S3_S9R_RECIPES.items()):
            stub_hits.clear()
            mu.mem_write(0x00104000, uipc_snap)
            mu.mem_write(0x00A00000, vpool_snap)
            mu.mem_write(0x01F1A000, thread_info_snap)
            mu.reg_write(UC_ARM_REG_CPSR, base_cpsr)
            if ai == 98:
                opt_tbl = SCRATCH + 0x70600
                mu.mem_write(opt_tbl, b"\x00" * 0x200)
                call_fn(0x63A82740 | 1, opt_tbl, opt_tbl, 0, 0, max_insns=200_000)
            elif ai == 99:
                msg_slot = SCRATCH + 0x70500
                mu.mem_write(msg_slot, b"\x00" * 16)
                call_fn(0x635DD4AC | 1, 0x00640100, msg_slot, 0x40, 0)
                msg_ptr = struct.unpack_from("<I", bytes(mu.mem_read(msg_slot, 4)), 0)[0]
                call_fn(0x635DD3E8 | 1, 0x006406A6, msg_ptr)
                mu.reg_write(UC_ARM_REG_CPSR, base_cpsr)
                mu.reg_write(UC_ARM_REG_SP, 0x01F19F00)
                mu.emu_start(0x63A01888 | 1, 0x63A018FA, count=200_000)
                self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x63A018FA)
            else:
                tl = tail_zero if tm == 0 else tail_b2
                w8 = [0] * 6 + [b2, b2] if tm == 0 else [b2] * 8
                a0, a1, a2, a3 = arg_sets[ai]
                mu.mem_write(0x01F1BF00, struct.pack("<32I", *([b2] * 32)))
                mu.mem_write(
                    b0,
                    struct.pack("<16I", b2, b1, b2, 0x10994400, 640, 480, 0x10994400, 0x01E00280, *w8)
                    + tl,
                )
                mu.mem_write(
                    b1,
                    struct.pack("<16I", b2, b2, b0, 16, 640, 480, 0x10994400, 0x01E00280, *w8) + tl,
                )
                mu.mem_write(
                    b2,
                    struct.pack("<16I", b2, b1, b0, b2, 640, 480, 0x10994400, 0x01E00280, *w8) + tl,
                )
                mu.mem_write(spec_buf, struct.pack("<16I", 0, b2, 0, 0, *([0] * 12)))
                mu.mem_write(rsw_buf, struct.pack("<8I", 3, 0, 0, 0, 0, 0, 0, 0))
                mu.mem_write(ptr_3670, struct.pack("<I", iml_cmn_obj))
                mu.mem_write(ptr_377c, struct.pack("<I", iml_cmn_obj + 0x100))
                mu.mem_write(parent_iml + 0xD9F8, struct.pack("<6I", 0, 0, 0, hdr_iml, hdr_iml, 0))
                mu.mem_write(parent_iml + 0xD96C, struct.pack("<I", iml_ch))
                call_fn((fva + d) | 1, a0, a1, a2, a3, max_insns=400_000)
            self.assertEqual(stub_hits, [], f"Stub hit on 0x{fva:08x}: {stub_hits}")
            executed_count += 1

        self.assertEqual(executed_count, 83)


if __name__ == "__main__":
    unittest.main()
