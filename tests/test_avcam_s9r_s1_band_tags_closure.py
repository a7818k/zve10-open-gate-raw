"""Complete closure of all 7 PR-#931-disjoint pure Slot-1 VA-band (0x635c6000..0x63760000) S9R tags (E3106).

1. Tracked shard & VA-band checks (always run in CI):
   - Verifies all 7 PR-#931-disjoint pure Slot-1 VA-band S9R tags (``CANNOT_QUEUE_EVENT``,
     ``INT_ERROR``, ``RG``, ``TCUB``, ``TIMING120p``, ``d``, ``debug``) are ``SPEC_READY`` in
     ``docs/avcam-map/shards/S9R_residue.json`` and cite ``E3106``.
   - Verifies all 89 new consumer functions (``82`` fast profiles + ``7`` specialized contracts) fall
     strictly inside Slot 1's ``S9R`` VA band ``[0x635c6000, 0x63760000)`` and are disjoint from the
     ``300`` previously verified ``E3103`` consumer functions (``300 + 89 == 389`` total consumer
     functions across ``207`` tag-string pairs / ``168`` unique string VAs).
2. Offline synthetic Thumb-2 Unicorn contract check (always runs in CI):
   - Exercises the 4-way ``tbb`` selector + ``type > 3`` assert guard of ``0x63d5b396``
     (``[r1 + 0x0c] <= 3`` dispatches cleanly; ``[r1 + 0x0c] > 3`` traps at ``0x0``).
3. Whole-image Thumb-2 PIC census + 6-binary ``LinkedHarnessV4`` execution (runs when local firmware
   tar is unpacked; cleanly skipped in CI):
   - Proves ``out_band == 0`` across ``[0x635c6000, 0x63dc7280)`` for all ``7`` tags, ``0``
     unreferenced strings on ``6`` tags, and ``0`` PIC or aligned/unaligned pointer references
     anywhere in ``av-cam.bin`` for the ``5`` GC'd ``.rodata`` strings of ``d``
     (``0x63ea6ec1``, ``0x63ea6efa``, ``0x63ea6f0b``, ``0x63ea6f40``, ``0x63ea6f7f``).
   - Executes all ``89`` newly promoted consumer functions end-to-end on 6-binary ``LinkedHarnessV4``
     using unmodified relocated ``.data`` C++ vtables with ``stub_hits == []`` and
     ``unhandled_ext_hits == []``.
"""
from __future__ import annotations

import bisect
import json
from pathlib import Path
import sqlite3
import struct
import unittest
from unittest.mock import patch

from unicorn import (
    UC_ARCH_ARM,
    UC_HOOK_INTR,
    UC_HOOK_MEM_READ,
    UC_MODE_THUMB,
    UC_PROT_ALL,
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

from tests.test_avcam_s1b_all_tags_spec_ready_closure import (
    ADF_CONSUMERS,
    SDF_CONSUMERS,
    VDF_CONSUMERS,
    VEF_CONSUMERS,
)
from tests.test_avcam_s1b_uipc_commands import _find_extracted_tar_root
from tools.research import avcam_linked_v3_specs as lv3
from tools.research import avcam_linked_v4_specs as lv4

AVCAM_BASE = 0x635C6000
S1_BAND_MIN = 0x635C6000
S1_BAND_MAX = 0x63760000
REPO_ROOT = Path(__file__).resolve().parents[1]
S9R_SHARD = REPO_ROOT / "docs/avcam-map/shards/S9R_residue.json"
EVIDENCE_PATH = REPO_ROOT / "docs/evidence/3106-avcam-9r-s1-band-tags-closure.md"

PURE_S1_S9R_TAGS_7: tuple[str, ...] = (
    "CANNOT_QUEUE_EVENT",
    "INT_ERROR",
    "RG",
    "TCUB",
    "TIMING120p",
    "d",
    "debug",
)

D_ORPHAN_STRINGS_5: tuple[int, ...] = (
    0x63EA6EC1,
    0x63EA6EFA,
    0x63EA6F0B,
    0x63EA6F40,
    0x63EA6F7F,
)

EXTRA_KERNEL_EXTS: frozenset[str] = frozenset({
    "__rt_mutex_init",
    "__mutex_do_init",
    "tmonitor_dump",
    "preempt_schedule",
    "hwtimer_schedule_timeout",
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
})

# 82 fast-profiled new consumer functions inside [0x635c6000, 0x63760000):
# fva -> (entry_va, mode, (vt0, vt1, vt2), stk_idx, reg_idx)
E3106_NEW_FAST_82: dict[int, tuple[int, str, tuple[int, int, int], int, int]] = {
    0x6363CE14: (0x6363CE14, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6363F25C: (0x6363F25C, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x63641C6C: (0x63641C6C, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x63641F3C: (0x63641F3C, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x63642394: (0x63642394, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x636425E4: (0x636425E4, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x63642D4C: (0x63642D4C, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x63642E18: (0x63642E18, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6364344C: (0x6364344C, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6364549C: (0x6364549C, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x63645AB0: (0x63645AB0, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x63649A10: (0x63649A10, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6364A1D8: (0x6364A1D8, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6364CB2C: (0x6364CB2C, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6364D818: (0x6364D818, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6364E22C: (0x6364E22C, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6365107C: (0x6365107C, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x63653DF0: (0x63653DF0, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6365B75C: (0x6365B75C, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6365B978: (0x6365B978, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6365B9DE: (0x6365B9DE, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6365BB76: (0x6365BB76, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6365BD20: (0x6365BD20, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6365C7C4: (0x6365C7C4, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6365D09C: (0x6365D09C, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6365D304: (0x6365D304, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6365D824: (0x6365D824, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6365E09C: (0x6365E09C, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x63664444: (0x63664444, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x63665444: (0x63665444, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x63667068: (0x63667068, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6366D510: (0x6366D510, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x636777BC: (0x636777BC, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x636793C8: (0x636793C8, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6367B4C8: (0x6367B4C8, "low", (0x644F8748, 0x644F8748, 0x644F8748), 0, 0),
    0x6367E330: (0x6367E330, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x63682ECC: (0x63682ECC, "bss_seed", (0x644F8A28, 0x644F84D0, 0x644F7EF0), 0, 0),
    0x6368707C: (0x6368707C, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6368787C: (0x6368787C, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x63688238: (0x63688238, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6368FE74: (0x6368FE74, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6369B8AE: (0x6369B8AE, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6369B96E: (0x6369B96E, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x6369BA2E: (0x6369BA2E, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x636EC028: (0x636EC028, "low", (0x644F06E8, 0x644E6370, 0x644E6370), 0, 0),
    0x636EC078: (0x636EC078, "low", (0x644F06E8, 0x644E6370, 0x644E6370), 0, 0),
    0x636ED0E4: (0x636ED0E4, "low", (0x644F0868, 0x644E6370, 0x644E6370), 0, 0),
    0x636ED3A0: (0x636ED3A0, "low", (0x644F0928, 0x644E6370, 0x644E6370), 0, 0),
    0x636ED408: (0x636ED408, "low", (0x644F0988, 0x644E6370, 0x644E6370), 0, 0),
    0x636EDA26: (0x636EDA26, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x636EDA4E: (0x636EDA4E, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x636EDA76: (0x636EDA76, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x636EEC48: (0x636EEC48, "low", (0x644F1148, 0x644E6370, 0x644E6370), 0, 0),
    0x636EEF9C: (0x636EEF9C, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x636EFB70: (0x636EFB70, "low", (0x644F13E0, 0x644E6370, 0x644E6370), 0, 0),
    0x636EFBBC: (0x636EFBBC, "low", (0x644F13E0, 0x644E6370, 0x644E6370), 0, 0),
    0x636F1986: (0x636F1986, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x636F19A2: (0x636F19A2, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x636F19EA: (0x636F19EA, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x636F1A1E: (0x636F1A1E, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x636F1A3A: (0x636F1A3A, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x636F1E24: (0x636F1E24, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x636F1EFA: (0x636F1EFA, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x636F1F5E: (0x636F1F5E, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x636F1F9E: (0x636F1F9E, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x636F41B4: (0x636F41B4, "low", (0x644F2710, 0x644E6370, 0x644E6370), 0, 0),
    0x636F41CC: (0x636F41CC, "low", (0x644F2710, 0x644E6370, 0x644E6370), 0, 0),
    0x636F41E4: (0x636F41E4, "low", (0x644F2710, 0x644E6370, 0x644E6370), 0, 0),
    0x636F41FC: (0x636F41FC, "low", (0x644F2710, 0x644E6370, 0x644E6370), 0, 0),
    0x636F424C: (0x636F424C, "low", (0x644F2710, 0x644E6370, 0x644E6370), 0, 0),
    0x636F4280: (0x636F4280, "low", (0x644F2750, 0x644E6370, 0x644E6370), 0, 0),
    0x636F42A0: (0x636F42A0, "low", (0x644F2750, 0x644E6370, 0x644E6370), 0, 0),
    0x636F42D4: (0x636F42D4, "low", (0x644F2750, 0x644E6370, 0x644E6370), 0, 0),
    0x636F4308: (0x636F4308, "low", (0x644F2750, 0x644E6370, 0x644E6370), 0, 0),
    0x636F4A1C: (0x636F4A1C, "low", (0x644F2898, 0x644E6370, 0x644E6370), 0, 0),
    0x636F4A6C: (0x636F4A6C, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x636F4AAC: (0x636F4AAC, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x636F4B08: (0x636F4B08, "low", (0x644F2898, 0x644E6370, 0x644E6370), 0, 0),
    0x636F4BA0: (0x636F4BA0, "low", (0x644F28F0, 0x644E6370, 0x644E6370), 0, 0),
    0x636F4BD0: (0x636F4BD0, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
    0x636F4C18: (0x636F4C18, "low", (0x644F28F0, 0x644E6370, 0x644E6370), 0, 0),
    0x636F4D04: (0x636F4D04, "low", (0x644E6370, 0x644E6370, 0x644E6370), 0, 0),
}

E3106_NEW_SPECIALIZED_7: tuple[int, ...] = (
    0x6365C228,
    0x6366C6CC,
    0x6369B702,
    0x636ED4A0,
    0x636F1952,
    0x636F19C2,
    0x636F4E20,
)


def _find_sqlite_db() -> Path | None:
    candidates = (
        REPO_ROOT / "artifacts/analysis/avcam-map/avcam_map.sqlite",
        Path(
            r"C:\Users\scosmiuc\OneDrive - Microsoft\Documents\VSCode Repos"
            r"\sony-a6400-research\artifacts\analysis\avcam-map\avcam_map.sqlite"
        ),
    )
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


class TrackedS9rS1BandTagsClosureTests(unittest.TestCase):
    """Always-run CI checks for the 7 PR-#931-disjoint pure Slot-1 S9R tags and synthetic Thumb-2 contract."""

    def test_all_7_pure_s1_band_s9r_tags_are_spec_ready_and_in_band(self) -> None:
        self.assertEqual(len(PURE_S1_S9R_TAGS_7), 7)
        self.assertEqual(len(E3106_NEW_FAST_82), 82)
        self.assertEqual(len(E3106_NEW_SPECIALIZED_7), 7)
        new_89 = set(E3106_NEW_FAST_82) | set(E3106_NEW_SPECIALIZED_7)
        self.assertEqual(len(new_89), 89)
        self.assertTrue(all(S1_BAND_MIN <= va < S1_BAND_MAX for va in new_89))

        e3103_set = {x[0] for x in (ADF_CONSUMERS + SDF_CONSUMERS + VDF_CONSUMERS + VEF_CONSUMERS)}
        self.assertEqual(new_89 & e3103_set, set())

        self.assertTrue(EVIDENCE_PATH.is_file(), f"Missing {EVIDENCE_PATH}")
        ev_text = EVIDENCE_PATH.read_text(encoding="utf-8")
        self.assertIn("90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e", ev_text)

        shard = json.loads(S9R_SHARD.read_text(encoding="utf-8"))
        by_tag = {row["tag"]: row for row in shard["items"]["tags"]}
        for tg in PURE_S1_S9R_TAGS_7:
            self.assertEqual(by_tag[tg]["state"], "SPEC_READY", f"{tg} not SPEC_READY")
            self.assertIn("E3106", by_tag[tg]["notes"], f"{tg} missing E3106 citation")

    def test_synthetic_timing120p_type_selector_and_assert_gate(self) -> None:
        """Offline Thumb-2 fixture modelling 0x63d5b396's [r1 + 0x0c] <= 3 guard vs str r3, [r3] assert."""
        code = bytes.fromhex("cb68032b02d8c018704700231b607047")
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x10000, 0x4000, UC_PROT_ALL)
        mu.mem_write(0x10000, code)
        ret_va = 0x10100
        rec_va = 0x12000

        for valid_type in (0, 1, 2, 3):
            mu.mem_write(rec_va + 0x0C, struct.pack("<I", valid_type))
            mu.reg_write(UC_ARM_REG_R0, 0x100)
            mu.reg_write(UC_ARM_REG_R1, rec_va)
            mu.reg_write(UC_ARM_REG_SP, 0x13F00)
            mu.reg_write(UC_ARM_REG_LR, ret_va | 1)
            mu.emu_start(0x10000 | 1, ret_va, count=32)
            self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0x100 + valid_type)

        mu.mem_write(rec_va + 0x0C, struct.pack("<I", 4))
        mu.reg_write(UC_ARM_REG_R0, 0x100)
        mu.reg_write(UC_ARM_REG_R1, rec_va)
        mu.reg_write(UC_ARM_REG_SP, 0x13F00)
        mu.reg_write(UC_ARM_REG_LR, ret_va | 1)
        with self.assertRaises(UcError):
            mu.emu_start(0x10000 | 1, ret_va, count=32)

    def test_skip_cleanly_when_firmware_absent(self) -> None:
        t = LinkedS9rS1BandTagsClosureTests("test_whole_image_pic_census_and_89_new_consumers_execute_cleanly")
        with patch("tests.test_avcam_s9r_s1_band_tags_closure._find_extracted_tar_root", return_value=None):
            with self.assertRaises(unittest.SkipTest):
                t.test_whole_image_pic_census_and_89_new_consumers_execute_cleanly()


class LinkedS9rS1BandTagsClosureTests(unittest.TestCase):
    """Whole-image Thumb-2 PIC census + 6-binary LinkedHarnessV4 execution for E3106."""

    def test_whole_image_pic_census_and_89_new_consumers_execute_cleanly(self) -> None:
        tar = _find_extracted_tar_root()
        if tar is None:
            self.skipTest("Unpacked ILCE-6400 v2.00 firmware.tar not present locally")

        img = (tar / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
        db_path = _find_sqlite_db()
        if db_path is not None:
            con = sqlite3.connect(str(db_path))
            try:
                f_starts = [r[0] for r in con.execute("SELECT va FROM function ORDER BY va")]
                tag_str_map = {
                    tg: {
                        va
                        for (va,) in con.execute(
                            "SELECT string_va FROM string_tag WHERE tag = ?", (tg,)
                        )
                    }
                    for tg in PURE_S1_S9R_TAGS_7
                }
            finally:
                con.close()

            all_svas = set().union(*tag_str_map.values())
            self.assertEqual(sum(len(v) for v in tag_str_map.values()), 207)
            self.assertEqual(len(all_svas), 168)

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
                if tg != "d":
                    self.assertTrue(all(str_to_fns[v] for v in svas), f"Unreferenced string in {tg}")
                else:
                    unreffed_d = sorted(v for v in svas if not str_to_fns[v])
                    self.assertEqual(tuple(unreffed_d), D_ORPHAN_STRINGS_5)

            for sva in D_ORPHAN_STRINGS_5:
                for cand_w in (sva, sva + 0xD9B80, sva - 0xD9B80):
                    self.assertEqual(img.find(struct.pack("<I", cand_w)), -1)

            all_discovered = set().union(*(str_to_fns[v] for v in all_svas))
            self.assertEqual(len(all_discovered), 389)
            self.assertTrue(all(S1_BAND_MIN <= f < S1_BAND_MAX for f in all_discovered))

            e3103_set = {x[0] for x in (ADF_CONSUMERS + SDF_CONSUMERS + VDF_CONSUMERS + VEF_CONSUMERS)}
            int_err_fns = set().union(*(str_to_fns[v] for v in tag_str_map["INT_ERROR"]))
            self.assertEqual(len(int_err_fns), 283)
            self.assertTrue(int_err_fns.issubset(e3103_set))
            self.assertEqual(all_discovered - e3103_set, set(E3106_NEW_FAST_82) | set(E3106_NEW_SPECIALIZED_7))

        with patch.object(
            lv4.lv3.v2,
            "ALLOWED_KERNEL_EXTS_V2",
            lv4.lv3.v2.ALLOWED_KERNEL_EXTS_V2 | EXTRA_KERNEL_EXTS,
        ):
            h4 = lv4.LinkedHarnessV4(tar)
            h4.mu.mem_map(0x70000000, 0x10000000, UC_PROT_READ | UC_PROT_WRITE)
            h4.mu.hook_add(
                UC_HOOK_INTR,
                lambda u, intno, _d: u.reg_write(UC_ARM_REG_R0, 0) if intno == 2 else None,
            )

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
                except Exception:
                    pass
                return h4.mu.reg_read(UC_ARM_REG_R0)

            h4.mu.reg_write(UC_ARM_REG_CPSR, 0x33)
            h4.mu.mem_write(h4.sp_init - 16, struct.pack("<4I", 0, 0, 0, h4.ret_base | 1))
            h4.mu.reg_write(UC_ARM_REG_SP, h4.sp_init - 16)
            try:
                h4.mu.emu_start(0x635DCB22 | 1, h4.ret_base, count=5_000_000)
            except Exception:
                pass
            for i_ctor in range(632):
                if i_ctor in (457, 537):
                    continue
                boot_call(struct.unpack_from("<I", h4.img, 0x63DCA700 - lv4.BASE + 4 * i_ctor)[0])
            for init_va, init_r0 in (
                (0x63742230, 0x640B9900),
                (0x63746070, 0x640B9988),
                (0x63749E68, 0),
                (0x636106A8, 0),
                (0x639EC68C, 0),
                (0x639EBA80, 0),
                (0x635E48B0, 0),
                (0x63C0CB00, 0),
            ):
                boot_call(init_va, init_r0)
            arm_call(0x105054, 0x00780000, 0x10000)
            arm_call(0x100094, 0x007D0000)
            vpool_buf = 0x00790000
            h4.mu.mem_write(vpool_buf, struct.pack("<2I", 0, 0x40000))
            for i_q, qid in enumerate((0x0061003C, 0x00930101, 0x00BD017A)):
                qd = 0x0078F000 + 0x40 * i_q
                h4.mu.mem_write(qd, struct.pack("<7I", 0, vpool_buf, vpool_buf, 0x40000, 0, 0x40000, 0))
                arm_call(
                    0x103B50,
                    qid,
                    0x0078FE00 + 4 * i_q,
                    0x638B844D if qid == 0x00930101 else 0x102438,
                    0,
                )
                arm_call(0x103E18, qid & 0xFFFF, qd)

            h4.km_boot = h4.kmalloc_cur[0]
            h4.mod_snap = bytes(h4.mu.mem_read(0x00100000, len(h4.mod_snap)))
            h4.low_ram_snap = bytes(h4.mu.mem_read(0x00200000, len(h4.low_ram_snap)))
            h4.rw_snap = bytes(h4.mu.mem_read(lv3.CODE_END, len(h4.rw_snap)))

            p0, p1, p2, p3 = h4.p0, h4.p1, h4.p2, h4.p3
            stk_ptr = struct.pack("<24I", *([p2, p3, p0, p1] * 6))
            stk_small = struct.pack("<24I", *([1, 0, p2, p3] * 6))
            r_sets = (
                (p0, p1, p2, p3),
                (0, p1, p2, p3),
                (p0, 0, p2, p3),
                (p0, 1, p2, p3),
                (0, 0, 0, 0),
            )

            for fva, (c_ent, mode, vts, s_i, r_i) in sorted(E3106_NEW_FAST_82.items()):
                h4.reset_for_fn()
                h4.mu.mem_write(vpool_buf, struct.pack("<2I", 0, 0x40000))
                if mode == "low":
                    for b in (p0, p1, p2, p3):
                        h4.mu.mem_write(b - 0x4000, h4.tmpl_low1)
                    h4.mu.mem_write(h4.low_lvl1 - 0x4000, h4.tmpl_low2)
                    h4.mu.mem_write(h4.low_lvl2 - 0x4000, h4.tmpl_low3)
                    h4.mu.mem_write(h4.low_leaf - 0x4000, h4.zero_low_leaf)
                    h4.mu.mem_write(h4.low_lvl1, struct.pack("<I", vts[1]))
                    h4.mu.mem_write(h4.low_lvl2, struct.pack("<I", vts[2]))
                else:
                    for b in (p0, p1, p2, p3):
                        h4.mu.mem_write(b - 0x4000, h4.tmpl_to_lvl1)
                    h4.mu.mem_write(h4.lvl1 - 0x4000, h4.tmpl_to_lvl2)
                    h4.mu.mem_write(h4.lvl2 - 0x4000, h4.tmpl_to_leaf)
                    h4.mu.mem_write(h4.leaf - 0x4000, h4.leaf_zero)
                    h4.mu.mem_write(h4.lvl1 + 0x2C, struct.pack("<I", 0x20100000))
                    h4.mu.mem_write(h4.lvl1, struct.pack("<I", vts[1]))
                    h4.mu.mem_write(h4.lvl2, struct.pack("<I", vts[2]))
                h4.mu.mem_write(p0, struct.pack("<I", vts[0]))
                h4.mu.mem_write(p1, struct.pack("<I", vts[1]))
                h4.mu.mem_write(p2, struct.pack("<I", vts[2]))
                h4.mu.mem_write(p3, struct.pack("<I", vts[1]))
                hm = None
                if mode == "bss_seed":
                    hm = h4.mu.hook_add(
                        UC_HOOK_MEM_READ,
                        lambda _u, _ac, ad, _rs, _v, _d: (
                            h4.mu.mem_write(ad & ~3, struct.pack("<I", p3))
                            if struct.unpack("<I", h4.mu.mem_read(ad & ~3, 4))[0] == 0
                            else None
                        ),
                        begin=0x6403A000,
                        end=0x644D337F,
                    )
                regs = r_sets[r_i]
                h4.mu.mem_write(h4.sp_init, stk_ptr if s_i == 0 else stk_small)
                h4.stub_hits.clear()
                h4.unhandled_ext_hits.clear()
                h4.mu.reg_write(UC_ARM_REG_CPSR, 0x33)
                h4.mu.reg_write(UC_ARM_REG_R0, regs[0])
                h4.mu.reg_write(UC_ARM_REG_R1, regs[1])
                h4.mu.reg_write(UC_ARM_REG_R2, regs[2])
                h4.mu.reg_write(UC_ARM_REG_R3, regs[3])
                h4.mu.reg_write(UC_ARM_REG_SP, h4.sp_init)
                h4.mu.reg_write(UC_ARM_REG_LR, h4.ret_base | 1)
                h4.mu.emu_start(c_ent | 1, h4.ret_base, count=200_000)
                if hm is not None:
                    h4.mu.hook_del(hm)
                self.assertEqual(h4.mu.reg_read(UC_ARM_REG_PC), h4.ret_base, f"fast fn {fva:#x}")
                self.assertEqual(h4.mu.reg_read(UC_ARM_REG_SP), h4.sp_init, f"fast fn {fva:#x}")
                self.assertEqual(h4.stub_hits, [], f"fast fn {fva:#x}")
                self.assertEqual(h4.unhandled_ext_hits, [], f"fast fn {fva:#x}")

            self_leaf = struct.pack("<I", h4.leaf) * (0x8000 // 4)
            vt_bx = 0x644E6370
            bx_lr_thumb = 0x63C01DC1
            big_obj = 0x20200000

            for fva, ent in (
                (0x636F1952, 0x636F194C),
                (0x636F19C2, 0x636F19BC),
                (0x636ED4A0, 0x636ED4A0),
                (0x636F4E20, 0x636F4E20),
                (0x6366C6CC, 0x6366C6CC),
                (0x6369B702, 0x6369B700),
                (0x6365C228, 0x6365C228),
            ):
                h4.reset_for_fn()
                h4.mu.mem_write(big_obj, struct.pack("<I", h4.lvl1) * (0x20000 // 4))
                h4.mu.mem_write(big_obj, struct.pack("<I", p0))
                h4.mu.mem_write(0x200E4B68, struct.pack("<I", p3))
                for b in (p0, p1, p2, p3):
                    h4.mu.mem_write(b - 0x4000, h4.tmpl_to_lvl1)
                if fva == 0x6369B702:
                    h4.mu.mem_write(p1 - 0x4000, h4.leaf_one)
                h4.mu.mem_write(h4.lvl1 - 0x4000, h4.tmpl_to_lvl2)
                h4.mu.mem_write(h4.lvl2 - 0x4000, h4.tmpl_to_leaf)
                h4.mu.mem_write(h4.lvl2 + 0x0C, struct.pack("<I", 0))
                h4.mu.mem_write(h4.leaf - 0x4000, self_leaf)
                for b in (p0, p1, p2, p3, h4.lvl1):
                    h4.mu.mem_write(b, struct.pack("<I", vt_bx))
                h4.mu.mem_write(
                    h4.lvl2,
                    struct.pack("<I", bx_lr_thumb if fva in (0x636ED4A0, 0x636F4E20) else vt_bx),
                )
                if fva == 0x6365C228:
                    h4.mu.mem_write(h4.sp_init, struct.pack("<24I", *([0] * 24)))
                    r_args = (big_obj, 0, 0, 0)
                elif fva == 0x6366C6CC:
                    h4.mu.mem_write(h4.sp_init, stk_ptr)
                    r_args = (big_obj, p1, p2, p3)
                else:
                    h4.mu.mem_write(h4.sp_init, stk_ptr)
                    r_args = (p0, p1, p2, p3)

                hm_s = h4.mu.hook_add(
                    UC_HOOK_MEM_READ,
                    lambda _u, _ac, ad, _rs, _v, _d: (
                        h4.mu.mem_write(ad & ~3, struct.pack("<I", p3))
                        if struct.unpack("<I", h4.mu.mem_read(ad & ~3, 4))[0] == 0
                        else None
                    ),
                    begin=0x6403A000,
                    end=0x644D337F,
                )
                h4.stub_hits.clear()
                h4.unhandled_ext_hits.clear()
                h4.mu.reg_write(UC_ARM_REG_CPSR, 0x33)
                h4.mu.reg_write(UC_ARM_REG_R0, r_args[0])
                h4.mu.reg_write(UC_ARM_REG_R1, r_args[1])
                h4.mu.reg_write(UC_ARM_REG_R2, r_args[2])
                h4.mu.reg_write(UC_ARM_REG_R3, r_args[3])
                h4.mu.reg_write(UC_ARM_REG_SP, h4.sp_init)
                h4.mu.reg_write(UC_ARM_REG_LR, h4.ret_base | 1)
                h4.mu.emu_start(ent | 1, h4.ret_base, count=300_000)
                h4.mu.hook_del(hm_s)
                self.assertEqual(h4.mu.reg_read(UC_ARM_REG_PC), h4.ret_base, f"spec fn {fva:#x}")
                self.assertEqual(h4.mu.reg_read(UC_ARM_REG_SP), h4.sp_init, f"spec fn {fva:#x}")
                self.assertEqual(h4.stub_hits, [], f"spec fn {fva:#x}")
                self.assertEqual(h4.unhandled_ext_hits, [], f"spec fn {fva:#x}")


if __name__ == "__main__":
    unittest.main()
