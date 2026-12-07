"""Linked Unicorn verification of 6 pure Slot-4 VA-band S9R tags and 237 v5 SPEC_READY upgrades (E6013)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import struct
import unittest
from unittest import mock

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, Uc
from unicorn.arm_const import (
    UC_ARM_REG_C13_C0_3,
    UC_ARM_REG_CPSR,
    UC_ARM_REG_FPSCR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
)

from tests import test_avcam_s2d_seven_binary_tags_and_contracts as _s2d_mod
from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v3_specs as lv3
from tools.research import avcam_linked_v4_specs as lv4

REPO_ROOT = Path(__file__).resolve().parent.parent
MAP_DIR = REPO_ROOT / "docs" / "avcam-map"
SHARD_9R_PATH = MAP_DIR / "shards" / "S9R_residue.json"
UPGRADES_2_PATH = MAP_DIR / "s4-band-upgrades-2.jsonl"

SIX_S4_TAGS: tuple[str, ...] = (
    "APL",
    "CompFace",
    "DRT",
    "KickPrc",
    "KickFOPD",
    "job_SB_ConvZpdHiResFrame",
)

# Verbatim 16-byte instruction slice from av-cam.bin (90d515cf...) at VA 0x63da9092..0x63da90a2:
# DRT HumanBody detection threshold check (ldrb.w r0, [r0, #0x38]; ldrh r3, [r1, #0xa]; cmp r3, r0; ite hs; movhs r0, #0; movlo r0, #1; bx lr).
DRT_HUMANBODY_THRESHOLD_0X63DA9092_HEX = "90f838004b8983422cbf002001207047"


def _find_tar_and_db() -> tuple[Path, Path] | None:
    env_bin = os.environ.get("AVCAM_BIN")
    if env_bin == "__missing__":
        return None
    roots = [
        REPO_ROOT,
        Path(r"C:\Users\scosmiuc\OneDrive - Microsoft\Documents\VSCode Repos\sony-a6400-research"),
    ]
    tar_root = None
    db_path = None
    for r in roots:
        cand_tar = r / "firmware" / "extracted_a6400" / "firmware.tar_unpacked"
        if (cand_tar / "0700_part_image" / "dev" / "nflasha3_unpacked" / "av-cam.bin").is_file():
            tar_root = cand_tar
            break
    for r in roots:
        cand_db = r / "artifacts" / "analysis" / "avcam-map" / "avcam_map.sqlite"
        if cand_db.is_file():
            db_path = cand_db
            break
    if tar_root is None or db_path is None:
        return None
    return tar_root, db_path


def _pack_val(sz: int, val: int) -> bytes:
    if sz == 1:
        return struct.pack("<B", val & 0xFF)
    if sz == 2:
        return struct.pack("<H", val & 0xFFFF)
    return struct.pack("<I", val & 0xFFFFFFFF)


class OfflineS9RS4BandTagsAndV5UpgradesTests(unittest.TestCase):
    """Offline CI checks for S9R 6 Slot-4 tags, s4-band-upgrades-2.jsonl, and verbatim DRT threshold fixture."""

    def test_s4_band_v5_upgrades_ledger_and_six_tags_invariants(self) -> None:
        self.assertTrue(UPGRADES_2_PATH.is_file())
        rows = [json.loads(ln) for ln in UPGRADES_2_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(rows), 237)

        prior_spec: set[int] = set()
        prior_decomp: set[int] = set()
        for p in sorted(MAP_DIR.glob("*.jsonl")):
            if p.name == UPGRADES_2_PATH.name:
                continue
            is_upg = "upgrades" in p.name
            for ln in p.read_text(encoding="utf-8").splitlines():
                if not ln.strip():
                    continue
                r = json.loads(ln)
                if not isinstance(r, dict) or "va" not in r:
                    continue
                va = int(r["va"], 16) if isinstance(r["va"], str) else r["va"]
                if is_upg or r.get("state") == "SPEC_READY":
                    prior_spec.add(va)
                elif r.get("state") == "DECOMPILED":
                    prior_decomp.add(va)

        last_va = -1
        for r in rows:
            va = int(r["va"], 16)
            self.assertEqual(va & 1, 0)
            self.assertGreater(va, last_va)
            last_va = va
            self.assertGreaterEqual(va, 0x63AA0000)
            self.assertLess(va, 0x63C40000)
            self.assertEqual(r["shard"], "9R")
            self.assertEqual(r["from_state"], "DECOMPILED")
            self.assertEqual(r["state"], "SPEC_READY")
            self.assertEqual(r["roles"], {"s4_band_v5_upgrade": ["E6013"]})
            self.assertEqual(r["visited_insns"], r["body_insns"])
            self.assertGreaterEqual(len(r["clean_profiles"]), 2)
            self.assertGreaterEqual(len(r["winning_runs"]), 2)
            self.assertEqual(len(r["receipt_sha256"]), 64)
            self.assertNotIn(va, prior_spec)
            self.assertIn(va, prior_decomp)

        s9r = json.loads(SHARD_9R_PATH.read_text(encoding="utf-8"))
        fn = s9r["functions"]
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], fn["total"])

        tag_map = {item["tag"]: item for item in s9r["items"]["tags"]}
        for tname in SIX_S4_TAGS:
            self.assertEqual(tag_map[tname]["state"], "SPEC_READY", tname)
            self.assertIn("E6013", tag_map[tname]["notes"])

    def test_verbatim_drt_humanbody_threshold_0x63da9092_in_unicorn(self) -> None:
        blob = bytes.fromhex(DRT_HUMANBODY_THRESHOLD_0X63DA9092_HEX)
        self.assertEqual(len(blob), 16)
        insns = list(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(blob, 0x63DA9092))
        self.assertEqual(insns[0].mnemonic, "ldrb.w")
        self.assertEqual(insns[-1].mnemonic, "bx")

        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        code_va, data_va, ret_va = 0x63DA9000, 0x20000000, 0x63DA9FF0
        mu.mem_map(code_va, 0x1000)
        mu.mem_map(data_va, 0x1000)
        mu.mem_write(0x63DA9092, blob)
        mu.mem_write(ret_va, b"\x70\x47")

        drt_obj, tgt_obj = data_va + 0x100, data_va + 0x200

        def eval_thresh(limit_u8: int, score_u16: int) -> int:
            mu.mem_write(drt_obj + 0x38, struct.pack("<B", limit_u8))
            mu.mem_write(tgt_obj + 0x0A, struct.pack("<H", score_u16))
            mu.reg_write(UC_ARM_REG_R0, drt_obj)
            mu.reg_write(UC_ARM_REG_R1, tgt_obj)
            mu.reg_write(UC_ARM_REG_SP, data_va + 0xF00)
            mu.reg_write(UC_ARM_REG_LR, ret_va | 1)
            mu.emu_start(0x63DA9092 | 1, ret_va)
            return mu.reg_read(UC_ARM_REG_R0)

        self.assertEqual(eval_thresh(50, 49), 1)
        self.assertEqual(eval_thresh(50, 50), 0)
        self.assertEqual(eval_thresh(50, 300), 0)

    def test_live_suite_skips_cleanly_without_firmware(self) -> None:
        with mock.patch.dict(os.environ, {"AVCAM_BIN": "__missing__"}):
            self.assertIsNone(_find_tar_and_db())
            with self.assertRaises(unittest.SkipTest):
                LinkedS9RS4BandTagsAndV5UpgradesTests.setUpClass()


class LinkedS9RS4BandTagsAndV5UpgradesTests(unittest.TestCase):
    """Live 6-binary and 7-binary Unicorn execution proving all 6 tags + 319 v5 SPEC_READY upgrades."""

    harness: lv4.LinkedHarnessV4 | None = None
    index: leaf_specs.Index | None = None
    book: lv3.WitnessBookV3 | None = None
    vm_helper: _s2d_mod.TestAvcamS2dSevenBinaryTagsAndContracts | None = None

    @classmethod
    def setUpClass(cls) -> None:
        found = _find_tar_and_db()
        if found is None or not _s2d_mod.HAVE_RUNTIME:
            raise unittest.SkipTest("Local extracted ILCE-6400 2.00 firmware or avcam_map.sqlite not present")
        tar_root, db_path = found
        cls.harness = lv4.LinkedHarnessV4(tar_root)
        cls.index = leaf_specs.Index(db_path)
        cls.book = lv3.WitnessBookV3(cls.harness.img, cls.index, db_path, REPO_ROOT)
        _s2d_mod.TestAvcamS2dSevenBinaryTagsAndContracts.setUpClass()
        cls.vm_helper = _s2d_mod.TestAvcamS2dSevenBinaryTagsAndContracts(
            "test_s2d_ratecontrol_rcvmpr_seg_and_45_functions_zero_stubs"
        )

    def test_six_s4_band_tags_spec_ready_zero_stubs(self) -> None:
        assert self.harness is not None and self.vm_helper is not None
        h = self.harness
        mu = h.mu
        h.reset_for_fn()

        def read_cstr(u: Uc, va: int) -> str:
            raw = bytes(u.mem_read(va, 192))
            return raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")

        rendered: list[str] = []
        vsn_bufs: list[int] = []

        def on_log(u: Uc, addr: int, _sz: int, _d: object) -> None:
            if addr in (0x6393FF0C, 0x637645E0):
                rendered.append(read_cstr(u, u.reg_read(UC_ARM_REG_R0)))
            elif addr == 0x63ABEA24:
                vsn_bufs.append(u.reg_read(UC_ARM_REG_R0))
            elif addr in (0x63DAC88A, 0x63B1D312) and vsn_bufs:
                rendered.append(read_cstr(u, vsn_bufs[-1]))

        hk_log = mu.hook_add(UC_HOOK_CODE, on_log, begin=0x637645E0, end=0x63DAC890)
        try:
            def call6(entry_va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0, stack_words: tuple[int, ...] = ()) -> int:
                h.stub_hits.clear()
                h.unhandled_ext_hits.clear()
                sp = h.sp_init
                if stack_words:
                    mu.mem_write(sp, struct.pack(f"<{len(stack_words)}I", *stack_words))
                mu.reg_write(UC_ARM_REG_C13_C0_3, h.threads)
                mu.reg_write(UC_ARM_REG_CPSR, 0x13)
                mu.reg_write(UC_ARM_REG_FPSCR, 0)
                mu.reg_write(UC_ARM_REG_R0, r0)
                mu.reg_write(UC_ARM_REG_R1, r1)
                mu.reg_write(UC_ARM_REG_R2, r2)
                mu.reg_write(UC_ARM_REG_R3, r3)
                mu.reg_write(UC_ARM_REG_SP, sp)
                mu.reg_write(UC_ARM_REG_LR, h.ret_base | 1)
                mu.emu_start(entry_va | 1, h.ret_base, count=600_000)
                self.assertEqual(mu.reg_read(UC_ARM_REG_PC), h.ret_base)
                self.assertEqual(mu.reg_read(UC_ARM_REG_SP), sp)
                self.assertEqual(h.stub_hits, [])
                self.assertEqual(h.unhandled_ext_hits, [])
                return mu.reg_read(UC_ARM_REG_R0)

            for b in (h.p0, h.p1, h.p2, h.p3):
                mu.mem_write(b - 0x4000, h.tmpl_low1)
            mu.mem_write(h.low_lvl1 - 0x4000, h.tmpl_low2)
            mu.mem_write(h.low_lvl2 - 0x4000, h.tmpl_low3)
            mu.mem_write(h.low_leaf - 0x4000, h.zero_low_leaf)
            mu.mem_write(0x643B64D8 + 0xE4, struct.pack("<I", (1 << 0x0F) | (1 << 0x17)))

            # 1. KickPrc (0x63b1dd80): quiet, NULL p_dist_data, and valid mapped p_dist_data
            prc_ctx = 0x6443A11E
            dist_buf = 0x20201000
            mu.mem_write(0x20204000, b"\x11" * 0x1000)
            mu.mem_write(0x20205000, b"\x22" * 0x1000)
            mu.mem_write(dist_buf, struct.pack("<IIBBBBIIHHIIHH", 0x20204000, 0x20205000, 1, 2, 3, 4, 960, 540, 16, 9, 1, 1, 3840, 2160))

            rendered.clear(); vsn_bufs.clear()
            mu.mem_write(prc_ctx + 0xF7, b"\x00\x00\x00\x00")
            self.assertEqual(call6(0x63B1DD80, h.p0, h.p1, h.p2, h.p3, (h.p2, dist_buf, h.p0, h.p1, h.p2, h.p3, h.p0, h.p1)), 0)
            self.assertFalse(any("[KickPrc]" in s or "NULL_point" in s for s in rendered))

            rendered.clear(); vsn_bufs.clear()
            mu.mem_write(prc_ctx + 0xF9, b"\x08")
            self.assertEqual(call6(0x63B1DD80, h.p0, h.p1, h.p2, h.p3, (h.p2, 0, h.p0, h.p1, h.p2, h.p3, h.p0, h.p1)), 0)
            self.assertIn("[Astra]p_dist_data = NULL_point", rendered)

            rendered.clear(); vsn_bufs.clear()
            self.assertEqual(call6(0x63B1DD80, h.p0, h.p1, h.p2, h.p3, (h.p2, dist_buf, h.p0, h.p1, h.p2, h.p3, h.p0, h.p1)), 0)
            self.assertIn("[KickPrc]p_dist_data( dist_hvector:0x20204000, dist_vvector:0x20205000, float:1,2, shift:3,4)", rendered)
            self.assertIn("center:960,540, form:16,9, en_roll:1, en_itp:1, st_img_size:3840,2160)", rendered)

            # 2. KickFOPD (0x63b37fc0 and shrink-wrapped 0x63b384ec / 0x63b384f6)
            for entry_va, once_va in ((0x63B37FC0, 0x6449A9DE), (0x63B384EC, 0x6449A9D9)):
                rendered.clear(); vsn_bufs.clear()
                mu.mem_write(0x6449A9E0, b"\x00")
                mu.mem_write(once_va, b"\x00")
                self.assertEqual(call6(entry_va, h.p0, h.p1, h.p2, h.p3, (h.p2, h.p3, h.p0, h.p1, h.p2, h.p3, h.p0, h.p1)), 0)
                self.assertIn("[IDT]: [KickFOPD] Kick_Fopd is false, SetFOPD should not work well", rendered)
                self.assertEqual(mu.mem_read(once_va, 1)[0], 1)

                rendered.clear(); vsn_bufs.clear()
                self.assertEqual(call6(entry_va, h.p0, h.p1, h.p2, h.p3, (h.p2, h.p3, h.p0, h.p1, h.p2, h.p3, h.p0, h.p1)), 0)
                self.assertNotIn("[IDT]: [KickFOPD] Kick_Fopd is false, SetFOPD should not work well", rendered)

                rendered.clear(); vsn_bufs.clear()
                mu.mem_write(0x6449A9E0, b"\x01")
                mu.mem_write(once_va, b"\x00")
                self.assertEqual(call6(entry_va, h.p0, h.p1, h.p2, h.p3, (h.p2, h.p3, h.p0, h.p1, h.p2, h.p3, h.p0, h.p1)), 0)
                self.assertEqual(mu.mem_read(once_va, 1)[0], 0)

            # 3. CompFace: construct via real 0x63b053b8 + 0x63b05264 + 0x63b04e84 (limit=3)
            cf_base = 0x20230000
            mu.mem_write(cf_base, b"\x00" * 0x2000)
            c6, c7, cf_this = cf_base + 0x18, cf_base + 0x488, cf_base + 0x498
            call6(0x63B053B8, c6)
            call6(0x63B05264, c7)
            call6(0x63B04E84, cf_this, cf_base + 0xC, c6, c7, (3, 1, 0, 0))

            rendered.clear(); vsn_bufs.clear()
            call6(0x63B04E34, cf_this)
            self.assertIn("[CompFace] init", rendered)

            rect_arg, body_list = cf_base + 0x800, cf_base + 0x900
            call6(0x63763B78, rect_arg)
            for step_i in (1, 2, 3):
                rendered.clear(); vsn_bufs.clear()
                self.assertEqual(call6(0x63B0501C, cf_this, rect_arg, body_list, cf_base + 0xA00, (0, 0, 0, 0)), 0)
                self.assertIn("[CompFace] Human body is not detected!!", rendered)
                self.assertIn(f"[CompFace] Stabilization mode ({step_i} th time/3)", rendered)
                self.assertEqual(mu.mem_read(cf_this + 0x15, 1)[0], step_i)

            rendered.clear(); vsn_bufs.clear()
            self.assertEqual(call6(0x63B0501C, cf_this, rect_arg, body_list, cf_base + 0xA00, (0, 0, 0, 0)), 0)
            self.assertIn("[CompFace] init", rendered)
            self.assertIn("[CompFace] Expired", rendered)
            self.assertEqual(mu.mem_read(cf_this + 0x15, 1)[0], 0)

            # 4. DRT: construct via real 0x63b14d1c -> init 0x63b14e5c + frame/rotate/start 0x63b14f14 -> 0x63b14ea0
            drt_this = 0x20260000
            mu.mem_write(drt_this, b"\x00" * 0x1000)
            call6(0x63B14D1C, drt_this, 1, 5, 3, (0, 0, 0, 0, 0, 0, 0, 0))

            rendered.clear(); vsn_bufs.clear()
            self.assertEqual(call6(0x63B14E5C, drt_this), 0)
            self.assertIn("cancel Human Detection", rendered)

            drt_r1, drt_r2, drt_src4 = drt_this + 0x400, drt_this + 0x500, drt_this + 0x600
            mu.mem_write(drt_r1 + 4, struct.pack("<H", 7))
            mu.mem_write(drt_r2 + 0xC, struct.pack("<IHHHH", 0x11, 640, 480, 100, 0))
            mu.mem_write(drt_src4, struct.pack("<I", 0x12345678))
            rendered.clear(); vsn_bufs.clear()
            self.assertEqual(call6(0x63B14F14, drt_this, drt_r1, drt_r2, 0, (drt_src4, 0, 0, 0)), 0)
            self.assertIn("[DRT] target frame 320/240/24/24.", rendered)
            self.assertIn("check rotate", rendered)
            self.assertIn("start Human Detection", rendered)

            # 5a. job_SB_ConvZpdHiResFrame (0x63bb94a4): valid-geometry continuation (0 errors)
            rendered.clear(); vsn_bufs.clear()
            rv_zpd_ok = call6(0x63BB94A4, h.p0, h.p1, h.p2, h.p3, (h.p2, h.p3, h.p0, h.p1, h.p2, h.p3, h.p0, h.p1))
            self.assertNotEqual(rv_zpd_ok, 0)
            self.assertNotIn("EC: [job_SB_ConvZpdHiResFrame] ERR_SETINFO: %d", rendered)
        finally:
            mu.hook_del(hk_log)

        # 5b & 6. 7-binary + DmmConfig.bin VM: APL (all 5 functions + 7 real DMM handles) and ZPD ERR_SETINFO
        mu7, call7, _uipc_fns, stub7, _sends7, _reg7 = self.vm_helper._build_seven_binary_vm()
        logs7: list[str] = []
        mu7.hook_add(
            UC_HOOK_CODE,
            lambda u, a, _s, _d: logs7.append(read_cstr(u, u.reg_read(UC_ARM_REG_R0))) if a == 0x6393FF0C else None,
            begin=0x6393FF0C,
            end=0x6393FF10,
        )
        scratch7 = _s2d_mod.SCRATCH
        apl_arg = scratch7 + 0x10000

        # Error paths across all 5 APL functions
        expected_apl_err = {
            0x63AFB858: "FW: [APL] SA Open Err2",
            0x63AFB470: "FW: [APL] Open Err1 (unit_hndl:0x%x)",
            0x63AFB348: "FW: [APL] Close Err1 (unit_hndl:0x%x)",
            0x63AFB240: "FW: [APL] SA Open Err",
            0x63AFB504: "FW: [APL] GetZimaNo Err %d",
        }
        for fn_va, exp_str in expected_apl_err.items():
            logs7.clear()
            mu7.mem_write(apl_arg, b"\x00" * 0x300)
            call7(fn_va | 1, apl_arg, apl_arg + 0x100, apl_arg + 0x180, apl_arg + 0x200)
            self.assertEqual(stub7, [])
            self.assertIn(exp_str, logs7)

        # Real DmmConfig.bin open handles: 0x63afb470 passes Open and reaches Free & Close Err1; 0x63afb348 closes all 7 handles cleanly
        hdls: list[int] = []
        for uid in (0x160, 0x164, 0x17B, 0x17C, 0x17D, 0x17E, 0x183):
            sl = scratch7 + 0x1E100 + len(hdls) * 16
            mu7.mem_write(sl, b"\x00" * 16)
            self.assertEqual(call7(0x63940BE4 | 1, sl, uid, 1, 0, stack4=5), 0)
            hdls.append(struct.unpack_from("<H", bytes(mu7.mem_read(sl, 2)), 0)[0])

        logs7.clear()
        mu7.mem_write(apl_arg, b"\x00" * 0x200)
        mu7.mem_write(apl_arg + 0x12, struct.pack("<HH", hdls[0], hdls[1]))
        self.assertEqual(call7(0x63AFB470 | 1, apl_arg), 2)
        self.assertIn("FW: [APL] Free & Close Err1 (unit_hndl:0x%x)", logs7)

        # Re-open hdls[0] if closed or open 2 more so all 7 are open for 0x63afb348
        hdls_close: list[int] = []
        for uid in range(0x160, 0x1B0):
            sl = scratch7 + 0x1E200 + len(hdls_close) * 16
            mu7.mem_write(sl, b"\x00" * 16)
            if call7(0x63940BE4 | 1, sl, uid, 1, 0, stack4=5) == 0:
                hdls_close.append(struct.unpack_from("<H", bytes(mu7.mem_read(sl, 2)), 0)[0])
                if len(hdls_close) == 7:
                    break
        self.assertEqual(len(hdls_close), 7)
        logs7.clear()
        mu7.mem_write(apl_arg, b"\x00" * 0x200)
        mu7.mem_write(apl_arg + 8, struct.pack("<7H", *hdls_close))
        call7(0x63AFB348 | 1, apl_arg)
        self.assertEqual(stub7, [])
        self.assertFalse(any("Close Err" in s and "unit_hndl" in s for s in logs7))

        # job_SB_ConvZpdHiResFrame invalid-geometry branch -> ERR_SETINFO: %d
        zpd_r7, zpd_r8, zpd_r2 = scratch7 + 0x20000, scratch7 + 0x28000, scratch7 + 0x30000
        mu7.mem_write(zpd_r7, b"\x00" * 0x6000)
        mu7.mem_write(zpd_r8, b"\x00" * 0x4000)
        mu7.mem_write(zpd_r2, b"\x00" * 0x6000)
        logs7.clear()
        call7(0x63BB94A4 | 1, zpd_r7, zpd_r8, zpd_r2, 0)
        self.assertEqual(stub7, [])
        self.assertIn("EC: [job_SB_ConvZpdHiResFrame] ERR_SETINFO: %d", logs7)

    def test_re_verify_all_237_v5_upgrades_in_linked_vm(self) -> None:
        assert self.harness is not None and self.index is not None and self.book is not None
        h = self.harness
        mu = h.mu
        p0, p1, p2, p3 = h.p0, h.p1, h.p2, h.p3
        zero_8k = b"\x00" * 0x8000
        zero_bss_ws = b"\x00" * 0x100000

        rows = [json.loads(ln) for ln in UPGRADES_2_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(rows), 237)

        for rec in rows:
            va = int(rec["va"], 16)
            resolved = lv4.resolve_and_decode_v4(self.book, va, rec["index_size"])
            self.assertIsNotNone(resolved, rec["va"])
            entry_va, _wit, cfg = resolved
            local_pcs, req_edges, _callees, _cmp_imms, _br_sites = cfg

            h.reset_for_fn()
            mu.mem_write(0x20200000, zero_bss_ws)
            v_pcs: list[int] = []
            vhk = mu.hook_add(
                UC_HOOK_CODE,
                lambda _u, a, _s, _d, lp=local_pcs: v_pcs.append(a) if a in lp else None,
                begin=entry_va,
                end=max(local_pcs) + 4,
            )
            c_vis: set[int] = set()
            c_edg: set[tuple[int, int]] = set()
            r_items: list[list] = []
            try:
                for w in rec["winning_runs"]:
                    r0, r1, r2, r3 = w["regs"]
                    zmode = bool(w["z"])
                    lf_one = bool(w["lf"])
                    vp = w["vp"]
                    h.stub_hits.clear()
                    h.unhandled_ext_hits.clear()
                    v_pcs.clear()
                    for b in (p0, p1, p2, p3):
                        mu.mem_write(b - 0x4000, zero_8k if zmode else h.tmpl_low1)
                    mu.mem_write(h.low_lvl1 - 0x4000, zero_8k if zmode else h.tmpl_low2)
                    mu.mem_write(h.low_lvl2 - 0x4000, zero_8k if zmode else h.tmpl_low3)
                    mu.mem_write(h.low_leaf - 0x4000, h.leaf_one if lf_one else h.zero_low_leaf)
                    if vp:
                        if 0x20000000 <= r0 < 0x20100000:
                            mu.mem_write(r0, struct.pack("<I", vp))
                            if zmode:
                                mu.mem_write(r0 + 4, struct.pack("<I", h.low_lvl1))
                                mu.mem_write(r0 + 8, struct.pack("<I", h.low_lvl1))
                        mu.mem_write(h.low_lvl1, struct.pack("<I", vp))
                    saved: list[tuple[int, bytes]] = []
                    for idx_b, ba in enumerate(w["bss"]):
                        saved.append((ba, bytes(mu.mem_read(ba, 4))))
                        ws_addr = 0x20204000 + idx_b * 0x10000
                        mu.mem_write(ba, struct.pack("<I", ws_addr if zmode else p3))
                    for ma, msz, mv in w["mp"]:
                        a4 = ma & ~3
                        orig4 = struct.unpack("<I", mu.mem_read(a4, 4))[0]
                        if not (lv4.BASE <= (orig4 & ~1) < lv4.CODE_END):
                            saved.append((ma, bytes(mu.mem_read(ma, msz))))
                            mu.mem_write(ma, _pack_val(msz, mv))
                    mu.mem_write(h.sp_init, struct.pack("<8I", p2, p3, p0, p1, p2, p3, 0, 1))
                    for cs_r in lv3.v2.CALLEE_SAVED_REGS:
                        mu.reg_write(cs_r, 0x55AA0000 | cs_r)
                    mu.reg_write(UC_ARM_REG_C13_C0_3, h.threads)
                    mu.reg_write(UC_ARM_REG_CPSR, 0x13)
                    mu.reg_write(UC_ARM_REG_FPSCR, 0)
                    mu.reg_write(UC_ARM_REG_R12, 0)
                    for dr in lv3.VFP_D_REGS:
                        mu.reg_write(dr, 0)
                    mu.reg_write(UC_ARM_REG_R0, r0)
                    mu.reg_write(UC_ARM_REG_R1, r1)
                    mu.reg_write(UC_ARM_REG_R2, r2)
                    mu.reg_write(UC_ARM_REG_R3, r3)
                    mu.reg_write(UC_ARM_REG_SP, h.sp_init)
                    mu.reg_write(UC_ARM_REG_LR, h.ret_base | 1)
                    mu.emu_start(entry_va | 1, h.ret_base, count=180_000)
                    for ma, orig_b in reversed(saved):
                        mu.mem_write(ma, orig_b)
                    self.assertEqual(mu.reg_read(UC_ARM_REG_PC), h.ret_base, rec["va"])
                    self.assertEqual(mu.reg_read(UC_ARM_REG_SP), h.sp_init, rec["va"])
                    self.assertEqual(h.stub_hits, [], rec["va"])
                    self.assertEqual(h.unhandled_ext_hits, [], rec["va"])
                    for cs_r in lv3.v2.CALLEE_SAVED_REGS:
                        self.assertEqual(mu.reg_read(cs_r), 0x55AA0000 | cs_r, rec["va"])
                    ret_r0 = mu.reg_read(UC_ARM_REG_R0)
                    c_vis.update(v_pcs)
                    c_edg.update(zip(v_pcs, v_pcs[1:]))
                    r_items.append([w["name"], [r0, r1, r2, r3], ret_r0, len(v_pcs)])
            finally:
                mu.hook_del(vhk)

            self.assertGreaterEqual(len(r_items), 2, rec["va"])
            self.assertEqual(c_vis, local_pcs, rec["va"])
            self.assertTrue(all(e in c_edg for e in req_edges), rec["va"])
            digest = hashlib.sha256(
                json.dumps(
                    {
                        "entry": f"{entry_va:#010x}",
                        "grade": "SPEC_READY",
                        "local_pcs": sorted(local_pcs),
                        "visited_pcs": sorted(local_pcs),
                        "runs": r_items,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest()
            self.assertEqual(digest, rec["receipt_sha256"], rec["va"])


if __name__ == "__main__":
    unittest.main()
