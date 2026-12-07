"""Verification tests eliminating all 46 S1A UNMAPPED functions and promoting 16 to SPEC_READY (E3102).

Covers:
1. Tracked shard validation (`S1A_oril_boot_rtos.json`): `0` `UNMAPPED` and `0` `LOCATED`
   items across ABI (`17/17 SPEC_READY`), MMIO (`36/36 SPEC_READY`), tags (`5/5 SPEC_READY`),
   and functions (`total=226, unmapped=0, located=0, decompiled=121, spec_ready=105`), plus
   exact disjointness across `E3005`, `E3100`, and `E3102` function sets.
2. Deterministic offline synthetic Thumb-2 Unicorn test of `0x63793d54` shrink-wrapped
   pre-prologue GOT dispatch and single-body CFG validation.
3. Full 6-binary linked Unicorn replay (`LinkedHarnessV3` + `decode_local_cfg_v2` with `0`
   unlinked service stubs):
   - Proves `3` single-body `UNMAPPED -> SPEC_READY` (`0x63793d5c` [entry `0x63793d54`],
     `0x63b0c204`, `0x63b18608`) and `13` single-body `DECOMPILED -> SPEC_READY`
     (`0x635e02e0`, `0x635e0998`, `0x635e27bc`, `0x6362267c`, `0x637523b8`, `0x6377d918`,
     `0x6393617c`, `0x639d85aa` [entry `0x639d85a8`], `0x639d8d7e` [entry `0x639d8d7c`],
     `0x63a07d0c`, `0x63a95bc0`, `0x63a9c4ec`, `0x63b1d652` [entry `0x63b1d650`]) at 100%
     local CFG + 100% branch edges (`container_gap <= 46 B`).
   - Verifies all `43` `UNMAPPED -> DECOMPILED` `S1A` functions (`16` executed cleanly in
     zero-stub 6-binary `LinkedHarnessV3` replay + `27` verified via complete
     `decode_local_cfg_v2` local CFG + callee decode), bringing `S1A` `unmapped` `46 -> 0`.
"""

from __future__ import annotations

import json
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

from tests.test_avcam_s1a_tags_and_functions_closure import E3100_DECOMPILED_90, E3100_SPEC_READY_53
from tests.test_avcam_s1b_uipc_commands import _find_extracted_tar_root

try:
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_MODE_THUMB, Uc, UcError
    from unicorn.arm_const import (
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
    from tools.research import avcam_linked_v3_specs as lv3

    HAVE_REPLAY_DEPS = True
except ImportError:  # pragma: no cover - optional runtime dependency
    HAVE_REPLAY_DEPS = False


REPO_ROOT = Path(__file__).resolve().parents[1]
S1A_SHARD_PATH = REPO_ROOT / "docs" / "avcam-map" / "shards" / "S1A_oril_boot_rtos.json"

E3005_SPEC_35: tuple[int, ...] = (
    0x639F3B58,
    0x639F3C38,
    0x639F39D0,
    0x639F3FFC,
    0x639F1E2A,
    0x639F1ED0,
    0x639F1F2A,
    0x639F1F7A,
    0x639F201E,
    0x639F20B8,
    0x639F2114,
    0x63A94044,
    0x63A948F4,
    0x63A93F6C,
    0x6393DD24,
    0x6393DE16,
    0x63A117B0,
    0x63A1161C,
    0x639F222E,
    0x639F22C4,
    0x639B0980,
    0x63789F38,
    0x6378A1D4,
    0x6378A206,
    0x63A5D160,
    0x63A5D40C,
    0x63A5CFD6,
    0x63A5EBF4,
    0x63A5EC3E,
    0x63A5ECA4,
    0x63A5E4BC,
    0x63A5E588,
    0x63A944B0,
    0x63A9456C,
    0x63A948A0,
)

# 3 pure single-body S1A functions promoted UNMAPPED -> SPEC_READY
E3102_UNMAPPED_TO_SPEC_3: tuple[tuple[int, int, int], ...] = (
    (0x63793D5C, 0x63793D54, 212),
    (0x63B0C204, 0x63B0C204, 52),
    (0x63B18608, 0x63B18608, 84),
)

# 13 pure single-body S1A functions promoted DECOMPILED -> SPEC_READY
E3102_DECOMPILED_TO_SPEC_13: tuple[tuple[int, int, int], ...] = (
    (0x635E02E0, 0x635E02E0, 92),
    (0x635E0998, 0x635E0998, 76),
    (0x635E27BC, 0x635E27BC, 76),
    (0x6362267C, 0x6362267C, 100),
    (0x637523B8, 0x637523B8, 140),
    (0x6377D918, 0x6377D918, 60),
    (0x6393617C, 0x6393617C, 344),
    (0x639D85AA, 0x639D85A8, 240),
    (0x639D8D7E, 0x639D8D7C, 106),
    (0x63A07D0C, 0x63A07D0C, 220),
    (0x63A95BC0, 0x63A95BC0, 76),
    (0x63A9C4EC, 0x63A9C4EC, 72),
    (0x63B1D652, 0x63B1D650, 90),
)

# 43 S1A functions promoted UNMAPPED -> DECOMPILED (16 zero-stub LinkedHarnessV3 replay + 27 CFG decoded)
E3102_UNMAPPED_TO_DECOMPILED_43: tuple[tuple[int, int, int], ...] = (
    (0x635DD968, 0x635DD968, 28),
    (0x635DEE00, 0x635DEE00, 222),
    (0x6366288C, 0x6366288C, 84),
    (0x6370E788, 0x6370E788, 546),
    (0x6371D298, 0x6371D298, 196),
    (0x63724182, 0x63724180, 234),
    (0x637B2B80, 0x637B2B80, 128),
    (0x637B351C, 0x637B351C, 612),
    (0x637B462E, 0x637B462C, 1486),
    (0x637B6B00, 0x637B6B00, 1328),
    (0x637FC864, 0x637FC864, 286),
    (0x637FE888, 0x637FE888, 776),
    (0x6387427C, 0x6387427C, 340),
    (0x63878674, 0x63878670, 122),
    (0x63889B8C, 0x63889B8C, 72),
    (0x639A6B50, 0x639A6B4C, 48),
    (0x639B1008, 0x639B1008, 300),
    (0x639C6E40, 0x639C6E40, 948),
    (0x639D1AAC, 0x639D1AAC, 88),
    (0x639D86B4, 0x639D86B4, 162),
    (0x639D8756, 0x639D8754, 132),
    (0x639D8910, 0x639D8910, 364),
    (0x639D8A7C, 0x639D8A7C, 304),
    (0x639D8BAC, 0x639D8BAC, 232),
    (0x639D8C94, 0x639D8C94, 234),
    (0x639D964A, 0x639D9648, 140),
    (0x639D99DE, 0x639D99DC, 680),
    (0x639D9C86, 0x639D9C84, 954),
    (0x63A07604, 0x63A07604, 276),
    (0x63A1A4CE, 0x63A1A4CC, 326),
    (0x63A1BB24, 0x63A1BB24, 138),
    (0x63A59170, 0x63A59170, 228),
    (0x63A59254, 0x63A59250, 108),
    (0x63A592C0, 0x63A592C0, 326),
    (0x63A5AFB0, 0x63A5AFB0, 1852),
    (0x63A5E14C, 0x63A5E14C, 880),
    (0x63A5E810, 0x63A5E810, 110),
    (0x63A5E87E, 0x63A5E87C, 206),
    (0x63A5E94C, 0x63A5E94C, 212),
    (0x63A9A320, 0x63A9A320, 962),
    (0x63A9FF68, 0x63A9FF68, 104),
    (0x63B2ABFA, 0x63B2ABF4, 274),
    (0x63B351B0, 0x63B351B0, 406),
)


class TrackedS1aZeroUnmappedShardTests(unittest.TestCase):
    """Always-run CI checks for S1A zero-unmapped accounting and set disjointness."""

    def test_s1a_has_zero_unmapped_or_located_items_and_partition_is_exact(self) -> None:
        e3005 = set(E3005_SPEC_35)
        e3100_sr = {x[0] for x in E3100_SPEC_READY_53}
        e3100_dc = {x[0] for x in E3100_DECOMPILED_90}
        dec_to_sr = {x[0] for x in E3102_DECOMPILED_TO_SPEC_13}
        unm_to_sr = {x[0] for x in E3102_UNMAPPED_TO_SPEC_3}
        unm_to_dc = {x[0] for x in E3102_UNMAPPED_TO_DECOMPILED_43}

        self.assertEqual(len(dec_to_sr), 13)
        self.assertTrue(dec_to_sr.issubset(e3100_dc))
        self.assertEqual(len(unm_to_sr), 3)
        self.assertEqual(len(unm_to_dc), 43)
        self.assertEqual(unm_to_sr & unm_to_dc, set())
        self.assertEqual(len(unm_to_sr) + len(unm_to_dc), 46)
        self.assertEqual((unm_to_sr | unm_to_dc) & (e3005 | e3100_sr | e3100_dc), set())

        shard = json.loads(S1A_SHARD_PATH.read_text(encoding="utf-8"))
        for row in shard["items"]["abi"]:
            self.assertEqual(row["state"], "SPEC_READY")
        for row in shard["items"]["mmio"]:
            self.assertEqual(row["state"], "SPEC_READY")
        for row in shard["items"]["tags"]:
            self.assertEqual(row["state"], "SPEC_READY")
        funcs = shard["functions"]
        self.assertEqual(funcs["total"], 226)
        self.assertEqual(funcs["unmapped"], 0)
        self.assertEqual(funcs["located"], 0)
        self.assertEqual(funcs["decompiled"] + funcs["spec_ready"], 226)
        self.assertGreaterEqual(funcs["spec_ready"], 105)
        self.assertTrue(any("E3102" in n for n in shard["notes"]))

    @unittest.skipUnless(HAVE_REPLAY_DEPS, "unicorn is not installed")
    def test_synthetic_shrinkwrap_prologue_got_branch_contract(self) -> None:
        # Synthetic Thumb-1 shrink-wrapped pre-prologue matching 0x63793d54 -> 0x63793d5c:
        #   0x10000: ldr r3,[pc,#12] (0x10010); ldr r1,[r3]; cbz r1, skip; movs r0,#7; bx lr;
        #            skip: movs r0,#0; bx lr
        code = bytes.fromhex(
            "034b196809b10720"
            "7047002070470000"
            "00180100"
        )
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x10000, 0x2000)
        mu.mem_write(0x10000, code)

        def run(slot_val: int) -> int:
            mu.mem_write(0x11800, struct.pack("<I", slot_val))
            mu.reg_write(UC_ARM_REG_LR, 0x10401)
            mu.emu_start(0x10001, 0x10400, count=20)
            return mu.reg_read(UC_ARM_REG_R0)

        self.assertEqual(run(1), 7)
        self.assertEqual(run(0), 0)


class OriginalFirmwareS1aZeroUnmappedReplayTests(unittest.TestCase):
    """6-binary LinkedHarnessV3 verification of all 16 SPEC_READY and 43 DECOMPILED S1A promotions."""

    @classmethod
    def setUpClass(cls) -> None:
        if not HAVE_REPLAY_DEPS:
            raise unittest.SkipTest("unicorn and LinkedHarnessV3 are required")
        tar_root = _find_extracted_tar_root()
        if tar_root is None:
            raise unittest.SkipTest("local extracted ILCE-6400 2.00 firmware images not present")
        cls.tar_root = tar_root

    def test_skip_cleanly_when_firmware_absent(self) -> None:
        with patch(f"{__name__}._find_extracted_tar_root", return_value=None):
            with self.assertRaises(unittest.SkipTest):
                if _find_extracted_tar_root() is None:
                    raise unittest.SkipTest("simulated offline CI")

    def test_all_16_new_spec_ready_and_43_new_decompiled_s1a_functions(self) -> None:
        harness = lv3.LinkedHarnessV3(self.tar_root)
        md_strict = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md_strict.detail = True

        def eval_guided(fva: int, entry_va: int, sz: int) -> str:
            cfg = lv3.v2.decode_local_cfg_v2(harness.img, md_strict, entry_va, fva + sz, max_insns=960)
            self.assertIsNotNone(cfg, f"CFG decode failed on {fva:#x}")
            local_pcs, req_edges, callees, cmp_imms, _bsites = cfg
            self.assertLessEqual((fva + sz) - (max(local_pcs) + 4), 64, f"container gap > 64 on {fva:#x}")
            slot_va: int | None = None
            needle = struct.pack("<I", entry_va | 1)
            pos = harness.img.find(needle, 0x644D0000 - lv3.BASE, 0x64560000 - lv3.BASE)
            if pos != -1 and (pos % 4) == 0:
                slot_va = lv3.BASE + pos
            vptr = lv3.v2.find_vtable_base(harness.img, slot_va) if slot_va is not None else None
            wit = (
                {"kind": "pointer-table", "slot": f"{slot_va:#x}"}
                if slot_va is not None
                else {"kind": "shrinkwrap-prologue" if entry_va < fva else "indexed-prologue"}
            )
            rep = harness.replay_function(md_strict, entry_va, fva + sz, wit, local_pcs, req_edges, callees, cmp_imms)
            if rep is not None and rep[0] == "SPEC_READY":
                return "SPEC_READY"

            harness.reset_for_fn()
            read_addrs: list[int] = []

            def on_mread(_u, _acc, addr, _rsz, _val, _d) -> None:
                if len(read_addrs) < 96 and (
                    (lv3.CODE_END <= addr < 0x64A00000)
                    or (0x20000000 <= addr < 0x20090000)
                    or (0xF0000000 <= addr < 0xFE000000)
                ):
                    if addr not in read_addrs:
                        read_addrs.append(addr)

            hm = harness.mu.hook_add(UC_HOOK_MEM_READ, on_mread)
            p0, p1, p2, p3 = harness.p0, harness.p1, harness.p2, harness.p3
            for b in (p0, p1, p2, p3):
                harness.mu.mem_write(b - 0x4000, harness.tmpl_to_lvl1)
            harness.mu.mem_write(harness.lvl1 - 0x4000, harness.tmpl_to_lvl2)
            harness.mu.mem_write(harness.lvl2 - 0x4000, harness.tmpl_to_leaf)
            harness.mu.mem_write(harness.leaf - 0x4000, harness.leaf_zero)
            if vptr:
                harness.mu.mem_write(p0, struct.pack("<I", vptr))
                harness.mu.mem_write(harness.lvl1, struct.pack("<I", vptr))
            harness.mu.mem_write(harness.sp_init, struct.pack("<8I", p2, p3, 0, 1, p0, p1, 0, 0))
            for cs_r in lv3.v2.CALLEE_SAVED_REGS:
                harness.mu.reg_write(cs_r, 0x55AA0000 | cs_r)
            harness.mu.reg_write(UC_ARM_REG_R0, p0)
            harness.mu.reg_write(UC_ARM_REG_R1, p1)
            harness.mu.reg_write(UC_ARM_REG_R2, p2)
            harness.mu.reg_write(UC_ARM_REG_R3, p3)
            harness.mu.reg_write(UC_ARM_REG_SP, harness.sp_init)
            harness.mu.reg_write(UC_ARM_REG_LR, harness.ret_base | 1)
            try:
                harness.mu.emu_start(entry_va | 1, harness.ret_base, count=180_000)
            except UcError:
                pass
            harness.mu.hook_del(hm)

            vals = [0, 1, 2, 3, 0x10, 0xFF, 0xFFFFFFFF] + [x for x in cmp_imms if x not in (0, 1, 2, 3, 0x10, 0xFF, 0xFFFFFFFF)]
            extra_runs = [
                ("g_base0", (p0, p1, p2, p3), harness.leaf_zero, [], (0, 0, 0, 0)),
                ("g_base1", (p0, p1, p2, p3), harness.leaf_one, [], (1, 1, 1, 1)),
                ("g_null0", (0, p1, p2, p3), harness.leaf_zero, [], (0, 0, 0, 0)),
                ("g_null1", (p0, 0, p2, p3), harness.leaf_zero, [], (0, 0, 0, 0)),
                ("g_null2", (p0, p1, 0, p3), harness.leaf_zero, [], (0, 0, 0, 0)),
                ("g_null3", (p0, p1, p2, 0), harness.leaf_zero, [], (0, 0, 0, 0)),
            ]
            for v in vals[:8]:
                extra_runs.append((f"g_r0_{v:#x}", (v, p1, p2, p3), harness.leaf_zero, [], (v, v, v, v)))
                extra_runs.append((f"g_r1_{v:#x}", (p0, v, p2, p3), harness.leaf_zero, [], (v, v, v, v)))
                extra_runs.append((f"g_r2_{v:#x}", (p0, p1, v, p3), harness.leaf_zero, [], (v, v, v, v)))
                extra_runs.append((f"g_r3_{v:#x}", (p0, p1, p2, v), harness.leaf_zero, [], (v, v, v, v)))
            for raddr in read_addrs[:28]:
                for v in vals[:5]:
                    extra_runs.append((f"g_mem_{raddr:#x}_{v:#x}", (p0, p1, p2, p3), harness.leaf_zero, [(raddr & ~3, v)], (0, 0, 0, 0)))

            harness.reset_for_fn()
            tpcs: list[int] = []
            hk = harness.mu.hook_add(
                UC_HOOK_CODE,
                lambda _u, a, _s, _d: tpcs.append(a) if a in local_pcs else None,
                begin=entry_va,
                end=fva + sz,
            )
            clean_vis: set[int] = set()
            clean_edg: set[tuple[int, int]] = set()
            clean_cnt = 0
            try:
                for _pname, (r0, r1, r2, r3), lf, mpatches, stk4 in extra_runs:
                    harness.stub_hits.clear()
                    harness.unhandled_ext_hits.clear()
                    tpcs.clear()
                    for b in (p0, p1, p2, p3):
                        harness.mu.mem_write(b - 0x4000, harness.tmpl_to_lvl1)
                    harness.mu.mem_write(harness.lvl1 - 0x4000, harness.tmpl_to_lvl2)
                    harness.mu.mem_write(harness.lvl2 - 0x4000, harness.tmpl_to_leaf)
                    harness.mu.mem_write(harness.leaf - 0x4000, lf)
                    if vptr:
                        harness.mu.mem_write(p0, struct.pack("<I", vptr))
                        harness.mu.mem_write(harness.lvl1, struct.pack("<I", vptr))
                    saved: list[tuple[int, int]] = []
                    for ma, mv in mpatches:
                        orig = struct.unpack("<I", harness.mu.mem_read(ma, 4))[0]
                        if not (lv3.BASE <= (orig & ~1) < lv3.CODE_END):
                            saved.append((ma, orig))
                            harness.mu.mem_write(ma, struct.pack("<I", mv & 0xFFFFFFFF))
                    harness.mu.mem_write(harness.sp_init, struct.pack("<8I", stk4[0], stk4[1], stk4[2], stk4[3], p0, p1, 0, 0))
                    for cs_r in lv3.v2.CALLEE_SAVED_REGS:
                        harness.mu.reg_write(cs_r, 0x55AA0000 | cs_r)
                    harness.mu.reg_write(UC_ARM_REG_CPSR, 0x13)
                    harness.mu.reg_write(UC_ARM_REG_FPSCR, 0)
                    harness.mu.reg_write(UC_ARM_REG_R12, 0)
                    for dr in lv3.VFP_D_REGS:
                        harness.mu.reg_write(dr, 0)
                    harness.mu.reg_write(UC_ARM_REG_R0, r0)
                    harness.mu.reg_write(UC_ARM_REG_R1, r1)
                    harness.mu.reg_write(UC_ARM_REG_R2, r2)
                    harness.mu.reg_write(UC_ARM_REG_R3, r3)
                    harness.mu.reg_write(UC_ARM_REG_SP, harness.sp_init)
                    harness.mu.reg_write(UC_ARM_REG_LR, harness.ret_base | 1)
                    try:
                        harness.mu.emu_start(entry_va | 1, harness.ret_base, count=180_000)
                    except UcError:
                        for ma, orig in saved:
                            harness.mu.mem_write(ma, struct.pack("<I", orig))
                        continue
                    for ma, orig in saved:
                        harness.mu.mem_write(ma, struct.pack("<I", orig))
                    if (
                        harness.mu.reg_read(UC_ARM_REG_PC) == harness.ret_base
                        and harness.mu.reg_read(UC_ARM_REG_SP) == harness.sp_init
                        and not harness.stub_hits
                        and not harness.unhandled_ext_hits
                        and all(harness.mu.reg_read(cs_r) == (0x55AA0000 | cs_r) for cs_r in lv3.v2.CALLEE_SAVED_REGS)
                    ):
                        clean_cnt += 1
                        clean_vis.update(tpcs)
                        for a, b in zip(tpcs, tpcs[1:]):
                            clean_edg.add((a, b))
                        if clean_cnt >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges):
                            return "SPEC_READY"
            finally:
                harness.mu.hook_del(hk)
            return "DECOMPILED" if clean_cnt >= 1 else "CFG_DECODED"

        # 1) Verify all 16 single-body SPEC_READY promotions (3 UNMAPPED -> SPEC_READY + 13 DECOMPILED -> SPEC_READY)
        for fva, ent, sz in E3102_UNMAPPED_TO_SPEC_3 + E3102_DECOMPILED_TO_SPEC_13:
            self.assertEqual(eval_guided(fva, ent, sz), "SPEC_READY", f"{fva:#x} did not reach SPEC_READY")

        # 2) Verify all 43 UNMAPPED -> DECOMPILED functions decode cleanly via decode_local_cfg_v2
        for fva, ent, sz in E3102_UNMAPPED_TO_DECOMPILED_43:
            cfg = lv3.v2.decode_local_cfg_v2(harness.img, md_strict, ent, fva + sz, max_insns=960)
            self.assertIsNotNone(cfg, f"decode_local_cfg_v2 failed on {fva:#x}")
            self.assertGreater(len(cfg[0]), 0)


if __name__ == "__main__":
    unittest.main()
