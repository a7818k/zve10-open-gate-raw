"""Linked Unicorn closure of 23 Shard-9R tags and 387 Shard-9R functions in Slot-4 VA band 0x63aa0000..0x63c40000 (E6011)."""

from __future__ import annotations

import json
import os
import struct
import unittest
from pathlib import Path
from unittest import mock

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, Uc
from unicorn.arm_const import (
    UC_ARM_REG_C13_C0_3,
    UC_ARM_REG_LR,
    UC_ARM_REG_R0,
    UC_ARM_REG_SP,
)

import tests.test_avcam_s2f_tags_and_functions_replay as _s2f_base
from tools.research import avcam_dashboard as dashboard
from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v3_specs as lv3

REPO_ROOT = Path(__file__).resolve().parent.parent
MAP_DIR = REPO_ROOT / "docs" / "avcam-map"
SHARD_9R_PATH = MAP_DIR / "shards" / "S9R_residue.json"
SETTING_LEDGER_PATH = MAP_DIR / "setting-functions.jsonl"

SLOT4_BAND_MIN = 0x63AA0000
SLOT4_BAND_MAX = 0x63C40000

PROMOTED_23_TAGS = (
    "DepthMap",
    "DetectPowerOffFactor",
    "af_mode",
    "app_af_mode",
    "cap_crop_type",
    "custom_wb_req_data_ch",
    "custom_wb_save_ch",
    "e_apsc_mode",
    "e_set_img_frame_size",
    "focus_hold_mode",
    "focus_zoom_caution_req",
    "front_eshutter",
    "image_frame_rate",
    "movie_af_lock_on_range_level",
    "object_tracking_mode",
    "output_mode",
    "raw_external_output",
    "slow_rec_quality",
    "uc_OUCrankFrameRate",
    "uc_OUCrankMode",
    "uc_frame_lock_on",
    "ul_ExGammaTablePointer",
    "wb_shift_LB",
)

NON_LEDGER_8_FUNCTIONS = (
    0x63B2D53A,
    0x63BD7570,
    0x63BD8A78,
    0x63BD9248,
    0x63BD9300,
    0x63BD9750,
    0x63BD99C8,
    0x63BD9A64,
)

# Verbatim 92-byte instruction + literal-pool slice from av-cam.bin (90d515cf...) at VA 0x63bdb400..0x63bdb45c
SETTER_0X63BDB400_HEX = (
    "114a10b57a44047a92f8c3170f4b8c427b4406d0022904d092f8c915013182f8"
    "c9150b4a017a7a4482f8c317094a9b5893f8323013f0010f03d00748784464f5"
    "65fd012010bd00bf38c88200d06d9c0016c88200fc490000a57b3a00"
)


def _find_sqlite_path() -> Path | None:
    if os.environ.get("AVCAM_BIN") is not None and not Path(os.environ["AVCAM_BIN"]).is_file():
        return None
    candidates = [REPO_ROOT / "artifacts" / "analysis" / "avcam-map" / "avcam_map.sqlite"]
    git_common = REPO_ROOT / ".git"
    if git_common.is_file():
        txt = git_common.read_text(encoding="utf-8", errors="replace").strip()
        if txt.startswith("gitdir:"):
            main_root = Path(txt.split(":", 1)[1].strip()).resolve().parents[2]
            candidates.append(main_root / "artifacts" / "analysis" / "avcam-map" / "avcam_map.sqlite")
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


class OfflineS9RS4BandMetadataAndFixtureTests(unittest.TestCase):
    """Always-run CI tests checking S9R tag/function counts and verbatim 0x63bdb400 setter contract."""

    def test_s9r_23_slot4_band_tags_and_387_functions_spec_ready_invariants(self) -> None:
        shards = dashboard.load_shards(MAP_DIR)
        dashboard.validate(shards, dashboard.load_denominators(MAP_DIR))
        s9r = shards["9R"]

        tag_map = {item["tag"]: item for item in s9r["items"]["tags"]}
        self.assertEqual(len(PROMOTED_23_TAGS), 23)
        for tname in PROMOTED_23_TAGS:
            self.assertEqual(tag_map[tname]["state"], "SPEC_READY", tname)
            self.assertIn("E6011", tag_map[tname]["notes"], tname)

        fn = s9r["functions"]
        self.assertEqual(fn["total"], 56782)
        self.assertGreaterEqual(fn["spec_ready"], 33138)
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], 56782)

        rows = [json.loads(line) for line in SETTING_LEDGER_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
        band_rows = [
            r for r in rows if r.get("shard") == "9R" and SLOT4_BAND_MIN <= int(r["va"], 16) < SLOT4_BAND_MAX
        ]
        self.assertEqual(len(band_rows), 379)
        band_set = {int(r["va"], 16) for r in band_rows}
        self.assertEqual(band_set & set(NON_LEDGER_8_FUNCTIONS), set())

    def test_setter_0x63bdb400_verbatim_92b_slice_all_6_branch_edges_in_unicorn(self) -> None:
        blob = bytes.fromhex(SETTER_0X63BDB400_HEX)
        self.assertEqual(len(blob), 92)
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = True
        cfg = lv3.v2.decode_local_cfg_v2(blob, md, 0x63BDB400, 0x63BDB446, base=0x63BDB400)
        self.assertIsNotNone(cfg)
        local_pcs, req_edges = cfg[0], cfg[1]
        self.assertEqual(len(local_pcs), 28)
        self.assertEqual(len(req_edges), 6)

        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        for page in (0x6393F000, 0x63BDB000, 0x63F82000, 0x64333000, 0x64407000, 0x645A6000, 0x71000000):
            mu.mem_map(page, 0x2000)
        mu.mem_write(0x63BDB400, blob)
        # Logger 0x6393ff0c stub in clean-room unit fixture: bx lr; return trampoline at 0x63bdbff0
        log_calls: list[int] = []
        mu.mem_write(0x6393FF0C, b"\x70\x47")
        mu.mem_write(0x63BDBFF0, b"\x70\x47")
        mu.mem_write(0x645A6BE0, struct.pack("<I", 0x643334E8))
        mu.hook_add(UC_HOOK_CODE, lambda u, _a, _s, _d: log_calls.append(u.reg_read(UC_ARM_REG_R0)), begin=0x6393FF0C, end=0x6393FF0E)

        vis: set[int] = set()
        edg: set[tuple[int, int]] = set()
        cur: list[int] = []
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: cur.append(a) if a in local_pcs else None, begin=0x63BDB400, end=0x63BDB446)

        req_va = 0x71000100
        g_set = 0x64407C40

        def run_case(prev_val: int, new_val: int, cnt_init: int, trace_on: int) -> tuple[int, int, int]:
            cur.clear()
            mu.mem_write(g_set + 0x7C3, bytes([prev_val]))
            mu.mem_write(g_set + 0x5C9, bytes([cnt_init]))
            mu.mem_write(0x643334E8 + 0x32, bytes([trace_on]))
            mu.mem_write(req_va + 8, bytes([new_val]))
            mu.reg_write(UC_ARM_REG_R0, req_va)
            mu.reg_write(UC_ARM_REG_SP, 0x71001F00)
            mu.reg_write(UC_ARM_REG_LR, 0x63BDBFF0 | 1)
            mu.emu_start(0x63BDB400 | 1, 0x63BDBFF0)
            vis.update(cur)
            for a, b in zip(cur, cur[1:]):
                edg.add((a, b))
            return (
                mu.reg_read(UC_ARM_REG_R0),
                mu.mem_read(g_set + 0x7C3, 1)[0],
                mu.mem_read(g_set + 0x5C9, 1)[0],
            )

        # 1. Equal (prev == new == 1), trace off -> +0x5c9 unchanged
        self.assertEqual(run_case(1, 1, 10, 0), (1, 1, 10))
        # 2. prev == 2, new == 0, trace off -> mode-2 skip leaves +0x5c9 unchanged
        self.assertEqual(run_case(2, 0, 10, 0), (1, 0, 10))
        # 3. prev == 1 != 2 and prev != new (3), trace on -> +0x5c9 increments to 11 and logger invoked
        self.assertEqual(run_case(1, 3, 10, 1), (1, 3, 11))
        self.assertEqual(len(log_calls), 1)
        self.assertEqual(vis, local_pcs)
        self.assertTrue(all(e in edg for e in req_edges))

    def test_live_suite_skips_cleanly_without_firmware_or_sqlite(self) -> None:
        with mock.patch.object(_s2f_base, "_find_extracted_tar_root", return_value=None):
            with self.assertRaises(unittest.SkipTest):
                LinkedS9RS4BandSettingAndDepthMapTests.setUpClass()


class LinkedS9RS4BandSettingAndDepthMapTests(unittest.TestCase):
    """5-binary linked Unicorn proof of all 387 S9R functions and 23 S9R tags in 0x63aa0000..0x63c40000."""

    vm: _s2f_base.LinkedS2FTagsAndFunctionsReplayTests | None = None
    db_path: Path | None = None

    @classmethod
    def setUpClass(cls) -> None:
        fw_root = _s2f_base._find_extracted_tar_root()
        db_path = _find_sqlite_path()
        if fw_root is None or db_path is None:
            raise unittest.SkipTest("Local extracted ILCE-6400 2.00 firmware or avcam_map.sqlite not present")

        class _IsolatedS9RVM(_s2f_base.LinkedS2FTagsAndFunctionsReplayTests):
            pass

        _IsolatedS9RVM.setUpClass()
        cls.vm = _IsolatedS9RVM("test_sio_and_spi_tags_spec_ready_zero_stubs")
        cls.db_path = db_path

    def _fresh_vm(self) -> _s2f_base.LinkedS2FTagsAndFunctionsReplayTests:
        assert self.vm is not None
        self.vm._reset_vm()
        self.vm.mu.mem_write(self.vm.tasks + 8, struct.pack("<I", self.vm.threads))
        tcb = 0x710FD000
        self.vm.mu.mem_write(tcb + 0x18, struct.pack("<I", 1))
        self.vm.mu.mem_write(tcb + 0x24, struct.pack("<I", 1))
        self.vm.mu.reg_write(UC_ARM_REG_C13_C0_3, tcb)
        return self.vm

    def test_all_379_setting_ledger_9r_functions_100pct_insn_and_branch_spec_ready(self) -> None:
        assert self.db_path is not None
        vm = self._fresh_vm()
        mu = vm.mu
        index = leaf_specs.Index(self.db_path)
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = True

        rows = [json.loads(line) for line in SETTING_LEDGER_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
        band_rows = [
            r for r in rows if r.get("shard") == "9R" and SLOT4_BAND_MIN <= int(r["va"], 16) < SLOT4_BAND_MAX
        ]
        self.assertEqual(len(band_rows), 379)

        g_set = vm._call_clean(0x63BE0C7C)
        lit_got = struct.unpack("<I", mu.mem_read(0x63BDB1D8, 4))[0]
        got_off = struct.unpack("<I", mu.mem_read(0x63BDB1DC, 4))[0]
        trace_ptr_va = ((0x63BDB1BA + lit_got) + got_off) & 0xFFFFFFFF
        trace_ctl = struct.unpack("<I", mu.mem_read(trace_ptr_va, 4))[0]

        req_buf = vm.big_buf + 0x20000
        out_buf = vm.big_buf + 0x24000
        sub_req = vm.big_buf + 0x26000
        mu.mem_write(sub_req, bytes(0x200))
        g_snap = bytes(mu.mem_read(g_set, 0x1000))

        total_insns = 0
        total_edges = 0
        for r in band_rows:
            fva = int(r["va"], 16)
            ret_max = max(int(s, 16) for s in r.get("return_sites", [hex(fva + 32)]))
            idx_row = index.rows.get(fva) or index.rows.get(fva + 2) or index.rows.get(fva + 4)
            end_va = max(ret_max + 4, (fva + idx_row[0] + 4) if idx_row else (fva + r["index_size"] + 4))
            cfg = lv3.v2.decode_local_cfg_v2(vm.img, md, fva, end_va, base=lv3.BASE)
            self.assertIsNotNone(cfg, f"CFG decode failed at {fva:#x}")
            local_pcs, req_edges = cfg[0], cfg[1]
            total_insns += len(local_pcs)
            total_edges += len(req_edges)

            vis: set[int] = set()
            edg: set[tuple[int, int]] = set()
            cur: list[int] = []
            hk = mu.hook_add(
                UC_HOOK_CODE,
                lambda _u, a, _s, _d: cur.append(a) if a in local_pcs else None,
                begin=fva,
                end=end_va,
            )
            try:
                for tr_bit, g_fill, req_fill, r1_val in (
                    (0, b"\x00", b"\x00", 0),
                    (0, b"\x00", b"\x00", 1),
                    (1, b"\x00", b"\x00", 1),
                    (1, b"\x00", b"\x01", 1),
                    (1, b"\x01", b"\x00", 1),
                    (1, b"\x02", b"\x00", 1),
                    (1, b"\x02", b"\x02", 1),
                    (1, b"\xff", b"\x00", 1),
                    (1, b"\x00", b"\xff", 1),
                ):
                    cur.clear()
                    mu.mem_write(trace_ctl + 0x32, bytes([tr_bit]))
                    mu.mem_write(g_set, g_fill * 0x1000)
                    mu.mem_write(req_buf, req_fill * 0x100)
                    mu.mem_write(out_buf, bytes(0x100))
                    try:
                        vm._call_clean(fva, req_buf, r1_val, out_buf, 0)
                    except Exception:
                        continue
                    vis.update(cur)
                    for a, b in zip(cur, cur[1:]):
                        edg.add((a, b))
                    if vis == local_pcs and all(e in edg for e in req_edges):
                        break

                if not (vis == local_pcs and all(e in edg for e in req_edges)):
                    for sel in range(1, 15):
                        for mismatch in (0, 1):
                            cur.clear()
                            mu.mem_write(trace_ctl + 0x32, bytes([mismatch]))
                            mu.mem_write(g_set, bytes([sel, 0, 0, 0]) * 0x400)
                            mu.mem_write(req_buf, bytes([sel ^ mismatch]) * 0x100)
                            mu.mem_write(req_buf + 8, bytes([sel]) + bytes([sel ^ mismatch]) * 31)
                            try:
                                vm._call_clean(fva, req_buf, 1, out_buf, 0)
                            except Exception:
                                continue
                            vis.update(cur)
                            for a, b in zip(cur, cur[1:]):
                                edg.add((a, b))
                            if vis == local_pcs and all(e in edg for e in req_edges):
                                break
                        if vis == local_pcs and all(e in edg for e in req_edges):
                            break

                if not (vis == local_pcs and all(e in edg for e in req_edges)):
                    for eq in (True, False):
                        for tr_bit in (0, 1):
                            cur.clear()
                            mu.mem_write(trace_ctl + 0x32, bytes([tr_bit]))
                            mu.mem_write(sub_req, bytes(0x200))
                            if not eq:
                                mu.mem_write(sub_req + 0x38, struct.pack("<I", 1))
                            mu.mem_write(req_buf + 8, struct.pack("<I", sub_req))
                            try:
                                vm._call_clean(fva, req_buf, 1, out_buf, 0)
                            except Exception:
                                continue
                            vis.update(cur)
                            for a, b in zip(cur, cur[1:]):
                                edg.add((a, b))
            finally:
                mu.hook_del(hk)
                mu.mem_write(g_set, g_snap)

            self.assertEqual(vis, local_pcs, f"incomplete insns on {fva:#x}: {sorted(local_pcs - vis)}")
            self.assertTrue(all(e in edg for e in req_edges), f"incomplete edges on {fva:#x}")

        self.assertEqual(total_insns, 8511)
        self.assertEqual(total_edges, 1469)

    def test_8_non_ledger_checkset_and_depthmap_functions_100pct_spec_ready(self) -> None:
        assert self.db_path is not None
        vm = self._fresh_vm()
        mu = vm.mu
        index = leaf_specs.Index(self.db_path)
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = True

        g_set = vm._call_clean(0x63BE0C7C)
        g_921 = vm._call_clean(0x63921CC0)
        req_buf = vm.big_buf + 0x20000
        sub921 = vm.big_buf + 0x21000
        mu.mem_write(sub921, bytes(0x200))
        mu.mem_write(g_921 + 8, struct.pack("<I", sub921))

        def verify_fn_100pct(fva: int, entry_va: int, cases: list[tuple[object, int, int]]) -> tuple[int, int]:
            sz = index.rows[fva][0]
            cfg = lv3.v2.decode_local_cfg_v2(vm.img, md, entry_va, fva + sz, base=lv3.BASE)
            self.assertIsNotNone(cfg, f"CFG decode failed at {fva:#x}")
            local_pcs, req_edges = cfg[0], cfg[1]
            vis: set[int] = set()
            edg: set[tuple[int, int]] = set()
            cur: list[int] = []
            hk = mu.hook_add(
                UC_HOOK_CODE,
                lambda _u, a, _s, _d: cur.append(a) if a in local_pcs else None,
                begin=entry_va,
                end=fva + sz,
            )
            try:
                for setup_fn, r0, r1 in cases:
                    cur.clear()
                    setup_fn()  # type: ignore[operator]
                    vm._call_clean(entry_va, r0, r1)
                    vis.update(cur)
                    for a, b in zip(cur, cur[1:]):
                        edg.add((a, b))
            finally:
                mu.hook_del(hk)
            self.assertEqual(vis, local_pcs, f"incomplete insns on {fva:#x}")
            self.assertTrue(all(e in edg for e in req_edges), f"incomplete edges on {fva:#x}")
            return len(local_pcs), len(req_edges)

        # 1..2. Single-field checkers 0x63bd8a78 (+0x870) and 0x63bd9300 (+0x765)
        for fn, gs_off in ((0x63BD8A78, 0x870), (0x63BD9300, 0x765)):
            verify_fn_100pct(
                fn,
                fn,
                [
                    (lambda off=gs_off: (mu.mem_write(g_set + (off & ~3), bytes(8)), mu.mem_write(req_buf, bytes(32))), req_buf, 0),
                    (lambda off=gs_off: (mu.mem_write(g_set + (off & ~3), bytes(8)), mu.mem_write(req_buf, bytes(32))), req_buf, 1),
                    (lambda off=gs_off: (mu.mem_write(g_set + (off & ~3), bytes(8)), mu.mem_write(req_buf + 8, b"\x01")), req_buf, 1),
                ],
            )

        # 3..4. Three-field checkers 0x63bd7570 (af_mode + app_af_mode) and 0x63bd9248 (front_eshutter + output_mode + raw_external_output)
        verify_fn_100pct(
            0x63BD7570,
            0x63BD7570,
            [
                (lambda: (mu.mem_write(g_set + 0x484, bytes(4)), mu.mem_write(g_set + 0x530, bytes(12)), mu.mem_write(req_buf, bytes(32))), req_buf, 0),
                (lambda: (mu.mem_write(g_set + 0x484, bytes(4)), mu.mem_write(g_set + 0x530, bytes(12)), mu.mem_write(req_buf, bytes(32))), req_buf, 1),
                (lambda: (mu.mem_write(g_set + 0x484, bytes(4)), mu.mem_write(g_set + 0x530, bytes(12)), mu.mem_write(req_buf + 8, b"\x01\x01")), req_buf, 1),
            ],
        )
        verify_fn_100pct(
            0x63BD9248,
            0x63BD9248,
            [
                (lambda: (mu.mem_write(g_set + 0x878, bytes(12)), mu.mem_write(req_buf, bytes(32))), req_buf, 0),
                (lambda: (mu.mem_write(g_set + 0x878, bytes(12)), mu.mem_write(req_buf, bytes(32))), req_buf, 1),
                (lambda: (mu.mem_write(g_set + 0x878, bytes(12)), mu.mem_write(req_buf + 8, b"\x01\x01\x01\x00\x00\x00")), req_buf, 1),
            ],
        )

        # 5. Crank control checker 0x63bd9750 (image_frame_rate + slow_rec_quality)
        en_off = struct.unpack("<I", mu.mem_read(0x63BD97B0, 4))[0]
        en_va = (0x63BD9766 + en_off) & 0xFFFFFFFF
        verify_fn_100pct(
            0x63BD9750,
            0x63BD9750,
            [
                (lambda: mu.mem_write(en_va, b"\x00"), req_buf, 0),
                (lambda: mu.mem_write(en_va, b"\x00"), req_buf, 1),
                (lambda: (mu.mem_write(en_va, b"\x01"), mu.mem_write(g_set + 0x11C, bytes(16)), mu.mem_write(req_buf, bytes(32))), req_buf, 1),
                (lambda: (mu.mem_write(en_va, b"\x01"), mu.mem_write(g_set + 0x11C, bytes(16)), mu.mem_write(req_buf + 8, b"\x01\x00\x00\x01")), req_buf, 1),
                (lambda: (mu.mem_write(en_va, b"\x01"), mu.mem_write(g_set + 0x11C, bytes(16)), mu.mem_write(req_buf + 8, b"\x01\x00\x00\x00")), req_buf, 1),
            ],
        )

        # 6..7. Crop checkers 0x63bd99c8 (e_apsc_mode + cap_crop_type) and 0x63bd9a64 (e_set_img_frame_size + cap_crop_type)
        calc_v0 = vm._call_clean(0x63DC42F0, 0, 0, 0) & 0xFF
        for fn in (0x63BD99C8, 0x63BD9A64):
            verify_fn_100pct(
                fn,
                fn,
                [
                    (lambda: None, req_buf, 0),
                    (lambda: (mu.mem_write(sub921 + 0xFC, struct.pack("<I", 1)), mu.mem_write(g_set + 0x90, struct.pack("<I", 0)), mu.mem_write(g_set + 0x1E8, struct.pack("<2I", 0, 0)), mu.mem_write(g_set + 0x1F0, bytes([calc_v0]))), req_buf, 1),
                    (lambda: (mu.mem_write(sub921 + 0xFC, struct.pack("<I", 1)), mu.mem_write(g_set + 0x1E8, struct.pack("<2I", 1, 1)), mu.mem_write(g_set + 0x1F0, bytes([calc_v0 ^ 1]))), req_buf, 1),
                    (lambda: (mu.mem_write(sub921 + 0xFC, struct.pack("<I", 0)), mu.mem_write(g_set + 0x1E8, struct.pack("<2I", 0, 0)), mu.mem_write(req_buf + 8, b"\x00")), req_buf, 1),
                    (lambda: (mu.mem_write(sub921 + 0xFC, struct.pack("<I", 0)), mu.mem_write(g_set + 0x1E8, struct.pack("<2I", 0, 0)), mu.mem_write(req_buf + 8, b"\x02")), req_buf, 1),
                ],
            )

        # 8. DepthMap 0x63b2d53a (pre-push entry 0x63b2d538: 107/107 instructions, 28/28 edges)
        lit_base = struct.unpack("<I", mu.mem_read(0x63B2D638, 4))[0]
        got_off = struct.unpack("<I", mu.mem_read(0x63B2D63C, 4))[0]
        dm_ptr_va = ((0x63B2D540 + lit_base) + got_off) & 0xFFFFFFFF
        dm_ctl = vm.big_buf + 0x22000
        dm_req = vm.big_buf + 0x23000
        mu.mem_write(dm_ctl, bytes(0x100))
        mu.mem_write(dm_ptr_va, struct.pack("<I", dm_ctl))
        fo_off = struct.unpack("<I", mu.mem_read(0x63B2D640, 4))[0]
        fo_va = (0x63B2D570 + fo_off) & 0xFFFFFFFF
        mu.mem_write(fo_va, b"\x00")
        ins_dm, edg_dm = verify_fn_100pct(
            0x63B2D53A,
            0x63B2D538,
            [
                (lambda: (mu.mem_write(dm_ctl + 0x1E, b"\x00"), mu.mem_write(dm_req, bytes(0x80))), dm_req, 0),
                (lambda: (mu.mem_write(dm_ctl + 0x1E, b"\x01"), mu.mem_write(dm_req, struct.pack("<5I", 0, 0, 0, dm_req + 0x40, dm_req + 0x60))), dm_req, 0),
                (lambda: (mu.mem_write(dm_ctl + 0x1E, b"\x01"), mu.mem_write(dm_req, struct.pack("<5I", 1, 1, 1, dm_req + 0x40, dm_req + 0x60))), dm_req, 0),
                (lambda: (mu.mem_write(dm_ctl + 0x1E, b"\x01"), mu.mem_write(dm_req, struct.pack("<5I", 2, 2, 2, dm_req + 0x40, dm_req + 0x60))), dm_req, 0),
                (lambda: (mu.mem_write(dm_ctl + 0x1E, b"\x01"), mu.mem_write(dm_req, struct.pack("<5I", 1, 0, 0, dm_req + 0x40, dm_req + 0x60))), dm_req, 0),
                (lambda: (mu.mem_write(dm_ctl + 0x1E, b"\x01"), mu.mem_write(dm_req, struct.pack("<5I", 1, 9, 0, dm_req + 0x40, dm_req + 0x60))), dm_req, 0),
                (lambda: (mu.mem_write(dm_ctl + 0x1E, b"\x01"), mu.mem_write(dm_req, struct.pack("<5I", 1, 9, 0, dm_req + 0x40, dm_req + 0x60))), dm_req, 0),
                (lambda: (mu.mem_write(dm_ctl + 0x1E, b"\x01"), mu.mem_write(dm_req, struct.pack("<5I", 1, 1, 9, dm_req + 0x40, dm_req + 0x60))), dm_req, 0),
                (lambda: (mu.mem_write(dm_ctl + 0x1E, b"\x01"), mu.mem_write(dm_req, struct.pack("<5I", 1, 1, 9, dm_req + 0x40, dm_req + 0x60))), dm_req, 0),
                (lambda: (mu.mem_write(dm_ctl + 0x1E, b"\x01"), mu.mem_write(dm_req, struct.pack("<5I", 9, 1, 1, dm_req + 0x40, dm_req + 0x60))), dm_req, 0),
                (lambda: (mu.mem_write(dm_ctl + 0x1E, b"\x01"), mu.mem_write(dm_req, struct.pack("<5I", 9, 1, 1, dm_req + 0x40, dm_req + 0x60))), dm_req, 0),
            ],
        )
        self.assertEqual(ins_dm, 107)
        self.assertEqual(edg_dm, 28)


if __name__ == "__main__":
    unittest.main()
