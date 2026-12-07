"""Shard 2B 100% replayed function closure (`0` UNMAPPED, `0` LOCATED) and DFE calibration contracts (`E4011`).

Verifies:
1. Offline synthetic set-partition and shard-accounting invariants across all
   `167` Shard `2B` functions (`0` `UNMAPPED`, `0` `LOCATED`, `88` `DECOMPILED`,
   `79` `SPEC_READY`, `0 + 0 + 88 + 79 == 167`).
2. `LinkedHarnessV4.replay_v4` (`stub_hits == []`, `unhandled_ext_hits == []`)
   across `9` Shard `2B` `SPEC_READY` functions (`0x63780ed4`..`0x63b3f340`) and
   `24` newly promoted `UNMAPPED/LOCATED -> DECOMPILED` functions (`>= 2` clean
   runs each).
3. Targeted `LinkedHarnessV3` DFE hardware-timer (`0x6376319c`), DMA channel-5
   status (`0xfc01d064` / `0xfc03b000`), and calibration status (`0xfc02cf20`)
   replays proving `100.00%` local instruction and conditional-branch coverage
   across `6` additional `SPEC_READY` functions (`0x63780910` via relocated
   `vtable = 0x644fac60`, `0x637829cc`, `0x63782a10`, `0x63782a50`, `0x6378332c`,
   and `0x63783540` across the 14-row phase table `0x63e06b14`) plus `0x637836d0`
   (`32 / 35` single-threaded instructions, `5 / 6` edges).
4. Six-binary DMM-linked (`dmm.ko` + `DmmConfig.bin` + `utimer.ko` +
   `osal_uipc.ko` + `liro.ko` + `backup.ko`) execution of all `6` `[IDT]` DMM
   allocators (`0x63b28eb4`, `0x63b2ab66`, `0x63b3aa14`, pre-push `0x63b3aa8c`,
   `0x63b3ab10`, `0x63b3ab90`) and the final `4` `[IDT]` functions (`0x63b28224`,
   `0x63b38fd0`, `0x63b3a380`, `0x63b415f8`) across `>= 4` clean runs each with
   `stub_hits == []`.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
from typing import Dict, List, Optional, Set, Tuple
import unittest

try:
    from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_MODE_ARM, Uc
    from unicorn.arm_const import (
        UC_ARM_REG_C1_C0_2,
        UC_ARM_REG_C13_C0_3,
        UC_ARM_REG_CPSR,
        UC_ARM_REG_FPEXC,
        UC_ARM_REG_LR,
        UC_ARM_REG_PC,
        UC_ARM_REG_R0,
        UC_ARM_REG_R1,
        UC_ARM_REG_R2,
        UC_ARM_REG_R3,
        UC_ARM_REG_SP,
        UC_CPU_ARM_CORTEX_A9,
    )

    HAS_DEPS = True
except ImportError:  # pragma: no cover
    HAS_DEPS = False

from tests import test_avcam_s1b_liro_backup_commands as s1b
from tests import test_avcam_s2_s2b_sens_idt_and_linked_contracts as s2b_e4009

REPO_ROOT = Path(__file__).resolve().parents[1]
S2B_SHARD_PATH = REPO_ROOT / "docs" / "avcam-map" / "shards" / "S2B_sensor_readout.json"

AVCAM_BASE = 0x635C6000
CODE_END = 0x63DD6000

V4_S2B_SPEC_READY_VAS: Tuple[int, ...] = (
    0x63780ED4,
    0x63782A9A,
    0x63B2B678,
    0x63B34C1C,
    0x63B39B78,
    0x63B39CBC,
    0x63B3D43C,
    0x63B3DF8E,
    0x63B3F340,
)

DFE_TARGETED_SPEC_READY_VAS: Tuple[int, ...] = (
    0x63780910,
    0x637829CC,
    0x63782A10,
    0x63782A50,
    0x6378332C,
    0x63783540,
)

V4_S2B_NEW_DECOMPILED_VAS: Tuple[int, ...] = (
    0x6378B094,
    0x63B2867E,
    0x63B2A430,
    0x63B2AA6E,
    0x63B2AD76,
    0x63B2B158,
    0x63B30242,
    0x63B30564,
    0x63B343B0,
    0x63B34514,
    0x63B34560,
    0x63B34C58,
    0x63B34EC4,
    0x63B36646,
    0x63B369D0,
    0x63B3AB90,
    0x63B3AC50,
    0x63B3B2E8,
    0x63B3CD9C,
    0x63B3D5F4,
    0x63B3D9A0,
    0x63B3DB84,
    0x63B3F034,
    0x63B3F390,
)

DMM_DFE_NEW_DECOMPILED_VAS: Tuple[int, ...] = (
    0x637836D0,
    0x63B28224,
    0x63B38FD0,
    0x63B3A380,
    0x63B415F8,
)

IDT_DMM_BOOT_ALLOCATORS: Tuple[int, ...] = (
    0x63B28EB4,
    0x63B2AB66,
    0x63B3AA14,
    0x63B3AA8C,
    0x63B3AB10,
    0x63B3AB90,
)


def _find_avcam_sqlite() -> Optional[Path]:
    candidates = [
        REPO_ROOT / "artifacts" / "analysis" / "avcam-map" / "avcam_map.sqlite",
    ]
    git_dir = REPO_ROOT / ".git"
    if git_dir.is_file():
        raw = git_dir.read_text(encoding="utf-8").strip()
        if raw.startswith("gitdir:"):
            common = Path(raw.split(":", 1)[1].strip()).resolve().parents[1]
            candidates.append(common.parent / "artifacts" / "analysis" / "avcam-map" / "avcam_map.sqlite")
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


class SyntheticS2b100PctReplayedAccountingTests(unittest.TestCase):
    """Offline CI verification of S2B 167/167 zero-unmapped/zero-located partition."""

    def test_s2b_zero_unmapped_and_zero_located_shard_counters(self) -> None:
        shard = json.loads(S2B_SHARD_PATH.read_text(encoding="utf-8"))
        self.assertEqual(shard["domain"], "2B")
        fn = shard["functions"]
        self.assertEqual(fn["total"], 167)
        self.assertEqual((fn["unmapped"], fn["located"], fn["decompiled"], fn["spec_ready"]), (0, 0, 88, 79))
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], 167)
        self.assertTrue(any("E4011" in note for note in shard["notes"]))

    def test_e4011_partition_covers_all_167_functions_without_overlap(self) -> None:
        prior_sr: Set[int] = set(s2b_e4009.PRIOR_S2B_SPEC_READY) | {r[0] for r in s2b_e4009.LV2_SR_2B_ROWS}
        prior_dec: Set[int] = (set(s2b_e4009.PRIOR_S2B_DECOMPILED) - {0x637688AC, 0x63775C10}) | {
            r[0] for r in s2b_e4009.LV2_DEC_2B_ROWS
        }
        self.assertEqual((len(prior_dec), len(prior_sr)), (69, 64))

        e4011_sr = set(V4_S2B_SPEC_READY_VAS) | set(DFE_TARGETED_SPEC_READY_VAS)
        e4011_dec = set(V4_S2B_NEW_DECOMPILED_VAS) | set(DMM_DFE_NEW_DECOMPILED_VAS)
        self.assertEqual(len(V4_S2B_SPEC_READY_VAS), 9)
        self.assertEqual(len(DFE_TARGETED_SPEC_READY_VAS), 6)
        self.assertEqual(len(e4011_sr), 15)
        self.assertEqual(len(e4011_dec), 29)

        self.assertEqual(e4011_sr & prior_sr, set())
        self.assertEqual(e4011_dec & prior_sr, set())
        self.assertEqual(e4011_dec & prior_dec, set())
        self.assertEqual(e4011_sr & e4011_dec, set())
        self.assertEqual(len(e4011_sr & prior_dec), 10)
        self.assertEqual(len(e4011_sr - prior_dec) + len(e4011_dec), 34)  # 33 UNMAPPED + 1 LOCATED

        final_sr = prior_sr | e4011_sr
        final_dec = (prior_dec - e4011_sr) | e4011_dec
        self.assertEqual(final_sr & final_dec, set())
        self.assertEqual((len(final_dec), len(final_sr)), (88, 79))
        self.assertEqual(len(final_dec) + len(final_sr), 167)


@unittest.skipUnless(HAS_DEPS, "Unicorn/Capstone not installed")
class OriginalFirmwareS2b100PctReplayedClosureTests(unittest.TestCase):
    """Execute LinkedHarnessV4, targeted DFE MMIO/timer, and 6-binary DMM replays across all E4011 S2B promotions."""

    tar_root: Path
    db_path: Path

    @classmethod
    def setUpClass(cls) -> None:
        s1b.OriginalFirmwareS1bLiroBackupCommandReplayTests.setUpClass()
        tar_root = s1b._find_extracted_tar_root()
        if tar_root is None:
            raise unittest.SkipTest("Extracted Sony ILCE-6400 v2.00 firmware tar not present locally")
        db_path = _find_avcam_sqlite()
        if db_path is None:
            raise unittest.SkipTest("avcam_map.sqlite index not present locally")
        cls.tar_root = tar_root
        cls.db_path = db_path

    def test_linked_v4_promotes_9_spec_ready_and_24_decompiled_s2b_functions(self) -> None:
        from tools.research import avcam_leaf_specs as leaf_specs
        from tools.research import avcam_linked_v2_specs as lv2
        from tools.research import avcam_linked_v3_specs as lv3
        from tools.research import avcam_linked_v4_specs as lv4

        h4 = lv4.LinkedHarnessV4(self.tar_root)
        index = leaf_specs.Index(self.db_path)
        book = lv3.WitnessBookV3(h4.img, index, self.db_path, REPO_ROOT)

        for fva in V4_S2B_SPEC_READY_VAS:
            sz = index.rows[fva][0]
            res = book.resolve_and_decode(fva, sz)
            if res is not None:
                entry_va, wit, cfg = res
            else:
                cfg = lv2.decode_local_cfg_v2(h4.img, book.md_strict, fva, fva + sz, max_insns=960)
                self.assertIsNotNone(cfg)
                entry_va, wit = fva, {"kind": "indexed-prologue"}
            local_pcs, req_edges, _callees, cmp_imms, _bsites = cfg
            grade, cnames, _crets, vis, _rsha = h4.replay_v4(
                book.md_strict, entry_va, fva + sz, wit, local_pcs, req_edges, cmp_imms
            )
            self.assertEqual(grade, "SPEC_READY", f"{fva:#x} expected SPEC_READY")
            self.assertEqual(vis, len(local_pcs))
            self.assertGreaterEqual(len(cnames), 2)

        for fva in V4_S2B_NEW_DECOMPILED_VAS:
            sz = index.rows[fva][0]
            res = book.resolve_and_decode(fva, sz)
            if res is not None:
                entry_va, wit, cfg = res
            else:
                cfg = lv2.decode_local_cfg_v2(h4.img, book.md_strict, fva, fva + sz, max_insns=960)
                self.assertIsNotNone(cfg)
                entry_va, wit = fva, {"kind": "indexed-prologue"}
            local_pcs, req_edges, _callees, cmp_imms, _bsites = cfg
            _grade, cnames, _crets, vis, _rsha = h4.replay_v4(
                book.md_strict, entry_va, fva + sz, wit, local_pcs, req_edges, cmp_imms
            )
            self.assertGreaterEqual(len(cnames), 2, f"{fva:#x} expected >= 2 clean runs")
            self.assertGreater(vis, 0)

    def test_dfe_calibration_and_vtable_contracts_100_percent_and_runner(self) -> None:
        from tools.research import avcam_leaf_specs as leaf_specs
        from tools.research import avcam_linked_v2_specs as lv2
        from tools.research import avcam_linked_v3_specs as lv3

        h = lv3.LinkedHarnessV3(self.tar_root)
        img = h.img
        index = leaf_specs.Index(self.db_path)
        book = lv3.WitnessBookV3(img, index, self.db_path, REPO_ROOT)

        tmr_base = struct.unpack_from("<I", img, 0x637631A4 - AVCAM_BASE)[0]
        tmr_val = [0]
        f20_val = [0]
        f20_seq: List[int] = []
        rb_val = [0x00010008]

        h.mu.hook_add(
            UC_HOOK_MEM_READ,
            lambda u, _t, a, _s, _v, _d: (
                tmr_val.__setitem__(0, (tmr_val[0] + 1_500_000) & 0xFFFFFFFF),
                u.mem_write(a, struct.pack("<I", tmr_val[0])),
            ),
            begin=tmr_base + 0xE0,
            end=tmr_base + 0xE3,
        )
        h.mu.hook_add(
            UC_HOOK_MEM_READ,
            lambda u, _t, a, _s, _v, _d: u.mem_write(a, struct.pack("<I", 0x08050000))
            if (struct.unpack("<I", u.mem_read(a, 4))[0] & 0x08000000)
            else None,
            begin=0xFC01D064,
            end=0xFC01D067,
        )
        h.mu.hook_add(
            UC_HOOK_MEM_READ,
            lambda u, _t, a, _s, _v, _d: u.mem_write(a, struct.pack("<I", rb_val[0])),
            begin=0xFC03B000,
            end=0xFC03BFFF,
        )
        h.mu.hook_add(
            UC_HOOK_MEM_READ,
            lambda u, _t, a, _s, _v, _d: u.mem_write(a, struct.pack("<I", f20_seq.pop(0) if f20_seq else f20_val[0])),
            begin=0xFC02CF20,
            end=0xFC02CF23,
        )

        def run_cfg_cases(fva: int, cases: List[Tuple[object, int, int]]) -> Tuple[int, int, int, int]:
            sz = index.rows[fva][0]
            cfg = lv2.decode_local_cfg_v2(img, book.md_strict, fva, fva + sz, max_insns=960)
            self.assertIsNotNone(cfg)
            local_pcs, req_edges_list, *_ = cfg
            vis: Set[int] = set()
            edg: Set[Tuple[int, int]] = set()
            prev = [None]

            def on_c(_u: Uc, a: int, _s: int, _d: object) -> None:
                if a in local_pcs:
                    if prev[0] is not None:
                        edg.add((prev[0], a))
                    vis.add(a)
                    prev[0] = a

            hk = h.mu.hook_add(UC_HOOK_CODE, on_c, begin=fva, end=fva + sz)
            try:
                for setup_fn, r0, r1 in cases:
                    h.reset_for_fn()
                    setup_fn()  # type: ignore[operator]
                    prev[0] = None
                    h.stub_hits.clear()
                    h.unhandled_ext_hits.clear()
                    h.mu.reg_write(UC_ARM_REG_R0, r0)
                    h.mu.reg_write(UC_ARM_REG_R1, r1)
                    h.mu.reg_write(UC_ARM_REG_SP, h.sp_init)
                    h.mu.reg_write(UC_ARM_REG_LR, h.ret_base | 1)
                    h.mu.emu_start(fva | 1, h.ret_base, count=300_000)
                    self.assertEqual(h.mu.reg_read(UC_ARM_REG_PC), h.ret_base)
                    self.assertEqual(h.stub_hits, [])
                    self.assertEqual(h.unhandled_ext_hits, [])
            finally:
                h.mu.hook_del(hk)
            req_set = set(req_edges_list)
            return len(vis), len(local_pcs), len(edg & req_set), len(req_set)

        # 1) 0x63780910: 41/41 (100%) C++ virtual method via relocated vtable 0x644fac60
        def setup_0910(unit_id: int) -> None:
            for b in (h.p0, h.p1, h.p2, h.p3):
                h.mu.mem_write(b - 0x4000, h.tmpl_to_lvl1)
            h.mu.mem_write(h.lvl1 - 0x4000, h.tmpl_to_lvl2)
            h.mu.mem_write(h.lvl2 - 0x4000, h.tmpl_to_leaf)
            h.mu.mem_write(h.leaf - 0x4000, h.leaf_zero)
            h.mu.mem_write(h.p0, struct.pack("<I", 0x644FAC60))
            h.mu.mem_write(h.p0 + 8, bytes([unit_id]))

        self.assertEqual(
            run_cfg_cases(0x63780910, [(lambda: setup_0910(0), h.p0, h.p1), (lambda: setup_0910(1), h.p0, h.p1)]),
            (41, 41, 0, 0),
        )

        # 2) 0x63782a10: 19/19 insns, 4/4 edges
        self.assertEqual(
            run_cfg_cases(
                0x63782A10,
                [
                    (lambda: (f20_seq.clear(), f20_val.__setitem__(0, 0)), 0, 0),
                    (lambda: (f20_seq.clear(), f20_val.__setitem__(0, 1)), 0, 0),
                ],
            ),
            (19, 19, 4, 4),
        )

        # 3) 0x637829cc: 24/24 insns, 6/6 edges
        self.assertEqual(
            run_cfg_cases(
                0x637829CC,
                [
                    (lambda: (h.mu.mem_write(0xFC01D060, struct.pack("<II", 0, 0)), rb_val.__setitem__(0, 0x10008)), 0, 8),
                    (lambda: (h.mu.mem_write(0xFC01D060, struct.pack("<II", 0, 0)), rb_val.__setitem__(0, 0)), 0, 8),
                    (
                        lambda: (
                            h.mu.mem_write(0xFC01D060, struct.pack("<II", 0x80000000, 0)),
                            rb_val.__setitem__(0, 0x10008),
                        ),
                        0,
                        8,
                    ),
                ],
            ),
            (24, 24, 6, 6),
        )

        # 4) 0x63782a50: 25/25 insns, 6/6 edges
        self.assertEqual(
            run_cfg_cases(
                0x63782A50,
                [
                    (
                        lambda: (h.mu.mem_write(0xFC01D060, struct.pack("<II", 0, 0)), rb_val.__setitem__(0, 0x10000)),
                        0,
                        0x10000,
                    ),
                    (lambda: (h.mu.mem_write(0xFC01D060, struct.pack("<II", 0, 0)), rb_val.__setitem__(0, 0)), 0, 0x10000),
                    (
                        lambda: (
                            h.mu.mem_write(0xFC01D060, struct.pack("<II", 0x80000000, 0)),
                            rb_val.__setitem__(0, 0x10000),
                        ),
                        0,
                        0x10000,
                    ),
                ],
            ),
            (25, 25, 6, 6),
        )

        # 5) 0x6378332c: 153/153 insns, 8/8 edges
        self.assertEqual(
            run_cfg_cases(
                0x6378332C,
                [
                    (
                        lambda: (
                            h.mu.mem_write(0x6452C3B0, b"\x00"),
                            h.mu.mem_write(0xFC01D060, struct.pack("<II", 0, 0)),
                            f20_seq.clear(),
                            f20_val.__setitem__(0, 0),
                        ),
                        0,
                        0,
                    ),
                    (
                        lambda: (
                            h.mu.mem_write(0x6452C3B0, b"\x00"),
                            h.mu.mem_write(0xFC01D060, struct.pack("<II", 0, 0)),
                            f20_seq.clear(),
                            f20_seq.extend([0, 0, 0, 0, 0, 2, 0, 0]),
                            f20_val.__setitem__(0, 0),
                        ),
                        0,
                        0,
                    ),
                    (
                        lambda: (
                            h.mu.mem_write(0x6452C3B0, b"\x00"),
                            h.mu.mem_write(0xFC01D060, struct.pack("<II", 0, 0)),
                            f20_seq.clear(),
                            f20_val.__setitem__(0, 2),
                        ),
                        0,
                        0,
                    ),
                    (
                        lambda: (
                            h.mu.mem_write(0x6452C3B0, b"\x02"),
                            h.mu.mem_write(0xFC01D060, struct.pack("<II", 0, 0)),
                            rb_val.__setitem__(0, 0x10000),
                        ),
                        0,
                        0,
                    ),
                    (
                        lambda: (
                            h.mu.mem_write(0x6452C3B0, b"\x02"),
                            h.mu.mem_write(0xFC01D060, struct.pack("<II", 0x80000000, 0)),
                            rb_val.__setitem__(0, 0x10000),
                        ),
                        0,
                        0,
                    ),
                ],
            ),
            (153, 153, 8, 8),
        )

        # 6) 0x63783540: 84/84 insns, 16/16 edges across 14-row phase table 0x63e06b14
        self.assertEqual(
            run_cfg_cases(
                0x63783540,
                [
                    (
                        lambda: (
                            h.mu.mem_write(0x6452C3B0, b"\x00"),
                            h.mu.mem_write(0xFC01D060, struct.pack("<II", 0, 0)),
                            rb_val.__setitem__(0, 0x00010018),
                        ),
                        0,
                        0,
                    ),
                    (
                        lambda: (
                            h.mu.mem_write(0x6452C3B0, b"\x02"),
                            h.mu.mem_write(0xFC01D060, struct.pack("<II", 0, 0)),
                            rb_val.__setitem__(0, 0x00010058),
                        ),
                        0,
                        0,
                    ),
                    (
                        lambda: (
                            h.mu.mem_write(0x6452C3B0, b"\x02"),
                            h.mu.mem_write(0xFC01D060, struct.pack("<II", 0x80000000, 0)),
                            rb_val.__setitem__(0, 0),
                        ),
                        0,
                        0,
                    ),
                ],
            ),
            (84, 84, 16, 16),
        )

        # 7) 0x637836d0: 32/35 insns, 5/6 edges across 4 clean single-threaded calibration runs -> DECOMPILED
        self.assertEqual(
            run_cfg_cases(
                0x637836D0,
                [
                    (
                        lambda: (
                            h.mu.mem_write(0x6452C3B0, b"\x00"),
                            h.mu.mem_write(0xFC01D060, struct.pack("<II", 0, 0)),
                            rb_val.__setitem__(0, 0x00010008),
                            f20_seq.clear(),
                            f20_val.__setitem__(0, 0),
                        ),
                        0,
                        0,
                    ),
                    (
                        lambda: (
                            h.mu.mem_write(0x6452C3B0, b"\x00"),
                            h.mu.mem_write(0xFC01D060, struct.pack("<II", 0, 0)),
                            rb_val.__setitem__(0, 0x00010008),
                            f20_seq.clear(),
                            f20_val.__setitem__(0, 2),
                        ),
                        0,
                        0,
                    ),
                    (
                        lambda: (
                            h.mu.mem_write(0x6452C3B0, b"\x02"),
                            h.mu.mem_write(0xFC01D060, struct.pack("<II", 0, 0)),
                            rb_val.__setitem__(0, 0x00010008),
                            f20_seq.clear(),
                            f20_val.__setitem__(0, 0),
                        ),
                        0,
                        0,
                    ),
                    (
                        lambda: (
                            h.mu.mem_write(0x6452C3B0, b"\x00"),
                            h.mu.mem_write(0xFC01D060, struct.pack("<II", 0, 0)),
                            rb_val.__setitem__(0, 0x00010008),
                            f20_seq.clear(),
                            f20_seq.extend([0, 0, 0, 0, 0]),
                            f20_val.__setitem__(0, 2),
                        ),
                        0,
                        0,
                    ),
                ],
            ),
            (32, 35, 5, 6),
        )

    def test_dmm_6binary_vm_replays_final_4_idt_functions_cleanly(self) -> None:
        from tools.research import avcam_leaf_specs as leaf_specs
        from tools.research import avcam_linked_v2_specs as lv2
        from tools.research import avcam_linked_v3_specs as lv3

        base_cls = s1b.OriginalFirmwareS1bLiroBackupCommandReplayTests
        img = base_cls.img
        dmm_raw = (self.tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko").read_bytes()
        utimer_raw = (self.tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko").read_bytes()
        dmm_cfg = (self.tar_root / "0800_appli/setting/DmmConfig.bin").read_bytes()
        self.assertEqual(hashlib.sha256(dmm_raw).hexdigest(), s2b_e4009.DMM_KO_SHA256)
        self.assertEqual(hashlib.sha256(utimer_raw).hexdigest(), s2b_e4009.UTIMER_KO_SHA256)
        self.assertEqual(hashlib.sha256(dmm_cfg).hexdigest(), s2b_e4009.DMM_CONFIG_SHA256)

        ext_base, ret_base = 0x00900000, 0x009FF000
        threads, tasks, tcb_va = 0x00200000, 0x00220000, 0x00230000
        preset_va, scratch, svc_stub = 0x00680000, 0x00880000, 0x00890000
        kmalloc_cur, filp_va = [0x01000000], 0x00240000

        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        mu.reg_write(UC_ARM_REG_C1_C0_2, 0x00F00000)
        mu.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
        mu.mem_map(0x00100000, 0x03000000)
        mu.mem_map(0x20000000, 0x05000000)
        mu.mem_map(AVCAM_BASE, 0x64A00000 - AVCAM_BASE)
        mu.mem_map(CODE_END | 0x80000000, 0x64A00000 - CODE_END)
        mu.mem_map(0xF0000000, 0x0FFF0000)
        mu.mem_map(0xFFFF0000, 0x00010000)
        mu.mem_write(AVCAM_BASE, img)
        mu.mem_write(0x644D3380, img[0x645ACF00 - AVCAM_BASE : 0x645ACF00 - AVCAM_BASE + 0xCEE64])
        mu.mem_write(preset_va, base_cls.preset_raw)
        mu.mem_write(ext_base, struct.pack("<I", 0xE12FFF1E) * (0x20000 // 4))
        mu.mem_write(ret_base, struct.pack("<I", 0xE12FFF1E) * 4)
        mu.mem_write(0xFFFF0FA0, struct.pack("<I", 0xE12FFF1E))
        mu.mem_write(0xFFFF0FC0, struct.pack("<5I", 0xE5923000, 0xE0533000, 0x05821000, 0xE1A00003, 0xE12FFF1E))
        mu.mem_write(0xFFFF0FE0, struct.pack("<2I", 0xEE1D0F70, 0xE12FFF1E))
        mu.mem_write(tcb_va + 0x18, struct.pack("<I", 1))
        mu.mem_write(tcb_va + 0x3C, struct.pack("<II", tcb_va + 0x3C, tcb_va + 0x3C))
        mu.reg_write(UC_ARM_REG_C13_C0_3, tcb_va)

        ext_dict: Dict[str, int] = {}
        ext_rev: Dict[int, str] = {}
        uipc_fns, _, _ = base_cls._load_ko(mu, base_cls.uipc_raw, 0x00100000, ext_base + 0x0000, ext_dict, ext_rev)
        for nm, va in uipc_fns.items():
            ext_dict[nm] = va
        utimer_fns, _, _ = base_cls._load_ko(mu, utimer_raw, 0x01E00000, ext_base + 0x2000, ext_dict, ext_rev)
        for nm, va in utimer_fns.items():
            ext_dict.setdefault(nm, va)
        bk_fns, _, _ = base_cls._load_ko(mu, base_cls.backup_raw, 0x00160000, ext_base + 0x4000, ext_dict, ext_rev)
        for nm, va in bk_fns.items():
            ext_dict.setdefault(nm, va)
        dmm_fns, _, _ = base_cls._load_ko(mu, dmm_raw, 0x01800000, ext_base + 0x8000, ext_dict, ext_rev)
        for nm, va in dmm_fns.items():
            ext_dict.setdefault(nm, va)
        liro_fns, liro_secs, liro_elf = base_cls._load_ko(
            mu, base_cls.liro_raw, 0x00120000, ext_base + 0xC000, ext_dict, ext_rev
        )

        lsym = liro_elf.get_section_by_name(".symtab")
        all_fns = {**uipc_fns, **utimer_fns, **bk_fns, **dmm_fns, **liro_fns}
        for idx in range(209):
            slot = 4 * idx
            mu.mem_write(svc_stub + slot, b"\x00\x20\x70\x47")
            mu.mem_write(0x635C60D8 + slot, struct.pack("<I", (svc_stub + slot) | 1))
        for rel in liro_elf.get_section_by_name(".rel.init.data").iter_relocations():
            slot = rel["r_offset"]
            if slot >= 209 * 4:
                continue
            sym = lsym.get_symbol(rel["r_info_sym"])
            shn = sym["st_shndx"]
            if isinstance(shn, int) and shn in liro_secs:
                mu.mem_write(0x635C60D8 + slot, struct.pack("<I", liro_secs[shn] + sym["st_value"]))
            elif sym.name in all_fns:
                mu.mem_write(0x635C60D8 + slot, struct.pack("<I", all_fns[sym.name]))
            elif sym.name in ext_dict:
                mu.mem_write(0x635C60D8 + slot, struct.pack("<I", ext_dict[sym.name]))

        mu.mem_write(threads + 0x08, struct.pack("<I", 0x5F000000))
        mu.mem_write(threads + 0x0C, struct.pack("<I", tasks))
        mu.mem_write(tasks + 8, struct.pack("<I", threads))
        mu.mem_write(tasks + 0x104, struct.pack("<I", 0x101))
        regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
        in_dmm_boot = [False]
        hw_clk = [1000]

        def on_ext(u: Uc, addr: int, _sz: int, _d: object) -> None:
            nm = ext_rev.get(addr & ~3)
            if not nm:
                return
            args = [u.reg_read(r) for r in regs]
            rv = 0
            if nm == "__memzero":
                if args[0]:
                    u.mem_write(args[0], bytes(min(args[1], 0x200000)))
            elif nm == "memset":
                if args[0]:
                    u.mem_write(args[0], bytes([args[1] & 0xFF]) * min(args[2], 0x200000))
                rv = args[0]
            elif nm in ("memcpy", "memmove", "__copy_to_user", "__copy_from_user"):
                if args[2] > 0:
                    u.mem_write(args[0], bytes(u.mem_read(args[1], min(args[2], 0x200000))))
                rv = 0 if nm in ("__copy_to_user", "__copy_from_user") else args[0]
            elif nm == "__aeabi_uidiv":
                rv = args[0] // args[1] if args[1] else 0
            elif nm == "__aeabi_uidivmod":
                q = args[0] // args[1] if args[1] else 0
                rem = args[0] % args[1] if args[1] else 0
                u.reg_write(UC_ARM_REG_R1, rem)
                rv = q
            elif nm == "hwtimer_read_clock_cpu":
                hw_clk[0] += 20_000_000
                u.reg_write(UC_ARM_REG_R1, hw_clk[0] >> 32)
                rv = hw_clk[0] & 0xFFFFFFFF
            elif nm in ("__kmalloc", "vmalloc", "kzalloc"):
                sz = max(min(args[0], 0x200000), 16)
                ptr = (kmalloc_cur[0] + 15) & ~15
                kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm == "kmem_cache_alloc":
                sz = 0x26000
                ptr = (kmalloc_cur[0] + 15) & ~15
                kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm == "__udif_kmalloc":
                sz = max(min(args[1], 0x200000), 16)
                ptr = (kmalloc_cur[0] + 15) & ~15
                kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm == "filp_open":
                rv = filp_va if in_dmm_boot[0] else 0xFFFFFFFE
            elif nm == "vfs_read":
                if args[0] == filp_va:
                    pos = struct.unpack("<Q", u.mem_read(args[3], 8))[0]
                    chunk = dmm_cfg[pos : pos + args[2]]
                    if chunk:
                        u.mem_write(args[1], chunk)
                        u.mem_write(args[3], struct.pack("<Q", pos + len(chunk)))
                    rv = len(chunk)
            elif nm in ("filp_close", "remap_pfn_range"):
                rv = 0
            elif nm in ("arch_phys_to_cache", "arch_phys_to_noncache", "arch_phys_to_va"):
                rv = 0x20000000 + (args[0] & 0x03FFFFFF)
            elif nm == "__get_free_pages":
                sz = 4096 << min(args[1], 8)
                ptr = (kmalloc_cur[0] + 4095) & ~4095
                kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm == "_find_first_zero_bit_le":
                if 0x100000 <= args[0] < 0x3100000 or 0x635C6000 <= args[0] < 0x64A00000:
                    word = struct.unpack("<I", u.mem_read(args[0], 4))[0]
                    rv = next((idx for idx in range(args[1]) if not ((word >> idx) & 1)), args[1])
            elif nm in (
                "wake_up_process",
                "rt_down_read_trylock",
                "rt_down_write_trylock",
                "pm_is_mem_alive",
                "osal_create_thread",
                "osal_create_waitable_thread",
            ):
                rv = 1
            u.reg_write(UC_ARM_REG_R0, rv)

        stub_hits: List[int] = []
        mu.hook_add(UC_HOOK_CODE, on_ext, begin=ext_base, end=ext_base + 0x1FFFF)
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: stub_hits.append(a - svc_stub) if (a - svc_stub) % 4 == 0 else None,
            begin=svc_stub,
            end=svc_stub + 0x400,
        )

        def call_fn(fn_va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0, count: int = 2_000_000) -> int:
            it_mask = (3 << 25) | (0x3F << 10)
            cpsr = mu.reg_read(UC_ARM_REG_CPSR)
            if cpsr & it_mask:
                mu.reg_write(UC_ARM_REG_CPSR, cpsr & ~it_mask)
            mu.reg_write(UC_ARM_REG_R0, r0)
            mu.reg_write(UC_ARM_REG_R1, r1)
            mu.reg_write(UC_ARM_REG_R2, r2)
            mu.reg_write(UC_ARM_REG_R3, r3)
            mu.reg_write(UC_ARM_REG_SP, threads + 0x1F00)
            mu.reg_write(UC_ARM_REG_LR, (ret_base | 1) if (fn_va & 1) else ret_base)
            mu.emu_start(fn_va, ret_base, count=count)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), ret_base)
            return mu.reg_read(UC_ARM_REG_R0)

        call_fn(uipc_fns["k_uipc_init"])
        call_fn(uipc_fns["k_osal_init"])
        call_fn(bk_fns["Data_init"], preset_va)
        sp0 = threads + 0x1F00
        mu.mem_write(sp0 - 16, struct.pack("<4I", 0, 0, 0, ret_base | 1))
        mu.reg_write(UC_ARM_REG_SP, sp0 - 16)
        mu.emu_start(0x635DCB22 | 1, ret_base, count=3_000_000)
        call_fn(utimer_fns["utimer_drv_init"])
        in_dmm_boot[0] = True
        r7 = struct.unpack("<I", mu.mem_read(0x1800218, 4))[0]
        mu.mem_write(scratch + 0x500, b"/setting/DmmConfig.bin\x00")
        mu.mem_write(r7 + 0x10, struct.pack("<I", scratch + 0x500))
        call_fn(dmm_fns["dmm_log_lkm_CreateArea"])
        call_fn(dmm_fns["dmm_module_InitModule"])
        in_dmm_boot[0] = False
        for idx in range(632):
            if idx not in (457, 537):
                call_fn(struct.unpack_from("<I", img, 0x63DCA700 - AVCAM_BASE + 4 * idx)[0])

        idt_geom = scratch + 0x1000
        mu.mem_write(idt_geom, struct.pack("<256H", *([64] * 256)))
        mu.mem_write(0x643D0E74, struct.pack("<I", idt_geom))
        mu.mem_write(0x643D0E4C, struct.pack("<I", idt_geom))
        mu.mem_write(0x643D0E70, struct.pack("<I", 64))
        mu.mem_write(0x643D0DB8, struct.pack("<I", 64))
        for alloc_fn in IDT_DMM_BOOT_ALLOCATORS:
            self.assertIn(call_fn(alloc_fn | 1), (0, 1))
            self.assertEqual(stub_hits, [])

        index = leaf_specs.Index(self.db_path)
        book = lv3.WitnessBookV3(img, index, self.db_path, REPO_ROOT)
        p0, p1, p2, p3 = 0x24010104, 0x24020104, 0x24030104, 0x24040104
        lvl1, lvl2, leaf = 0x24050104, 0x24060104, 0x24070104
        t1 = lv2._pack_ptr_page(lvl1, 0x8000)
        t2 = lv2._pack_ptr_page(lvl2, 0x8000)
        tl = lv2._pack_ptr_page(leaf, 0x8000)
        l_nz = lv2._pack_ptr_page(0x00020002, 0x8000)
        rw_snap = bytes(mu.mem_read(CODE_END, 0x64A00000 - CODE_END))
        low_snap = bytes(mu.mem_read(0x00100000, kmalloc_cur[0] + 0x10000 - 0x00100000))
        km_boot = kmalloc_cur[0]

        profiles_map = {
            0x63B28224: [(0, 0, 0, 0), (1, 0, 0, 0), (0, 1, 0, 0), (1, 1, 0, 0)],
            0x63B38FD0: [(p0, p1, p2, p3), (0, p1, p2, p3), (1, p1, p2, p3), (p0, 0, p2, p3)],
            0x63B3A380: [(p0, p1, p2, p3), (p0, 0, p2, p3), (p0, 1, p2, p3), (p0, p1, 0, p3)],
            0x63B415F8: [(p0, p1, p2, p3), (0, p1, p2, p3), (1, p1, p2, p3), (p0, 0, p2, p3)],
        }
        for fva, profs in profiles_map.items():
            sz = index.rows[fva][0]
            cfg = lv2.decode_local_cfg_v2(img, book.md_strict, fva, fva + sz, max_insns=960)
            self.assertIsNotNone(cfg)
            local_pcs = cfg[0]
            visited: Set[int] = set()
            hk = mu.hook_add(
                UC_HOOK_CODE,
                lambda _u, a, _s, _d, lp=local_pcs, vs=visited: vs.add(a) if a in lp else None,
                begin=fva,
                end=fva + sz,
            )
            try:
                for a0, a1, a2, a3 in profs:
                    kmalloc_cur[0] = km_boot
                    mu.mem_write(0x00100000, low_snap)
                    mu.mem_write(CODE_END, rw_snap)
                    for b in (0x24010000, 0x24020000, 0x24030000, 0x24040000):
                        mu.mem_write(b - 0x4000, t1)
                    mu.mem_write(0x24050000 - 0x4000, t2)
                    mu.mem_write(0x24060000 - 0x4000, tl)
                    mu.mem_write(0x24070000 - 0x4000, l_nz)
                    mu.mem_write(threads + 0x1F00, struct.pack("<8I", p0, p1, 0, 1, p0, p1, 0, 0))
                    stub_hits.clear()
                    call_fn(fva | 1, a0, a1, a2, a3, count=400_000)
                    self.assertEqual(stub_hits, [])
            finally:
                mu.hook_del(hk)
            self.assertGreaterEqual(len(visited), 30, f"{fva:#x} visited too few instructions")


if __name__ == "__main__":
    unittest.main()
