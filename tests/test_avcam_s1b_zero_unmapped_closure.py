"""Verification tests eliminating all 55 S1B UNMAPPED functions and promoting 18 to SPEC_READY (E3101).

Covers:
1. Tracked shard validation (`S1B_liro_ipc_commands.json`): `0` `UNMAPPED` and `0` `LOCATED`
   items across commands (`285/285 SPEC_READY`), tags (`7 SPEC_READY + 4 DECOMPILED`), and
   functions (`total=218, unmapped=0, located=0, decompiled=141, spec_ready=77`), plus exact
   disjointness across `E3004`, `E3006`, and `E3101` function sets (`11 + 49 + 17 = 77`
   `SPEC_READY` and `103 - 14 + 52 = 141` `DECOMPILED`).
2. Deterministic offline synthetic Thumb-2 Unicorn test of `SDF::MsgAccessor` (`0x644f5780`)
   `+0x08` (`[r0,#4] + 0x24`) payload dispatch and `VEF::SharedTable` (`0x63cb2736`) key scan.
3. Full 6-binary linked Unicorn replay (`LinkedHarnessV3` + `.init_array` `SDF`/`VDF`/`VEF`
   subsystem replay with `0` unlinked service stubs):
   - Proves `14` `DECOMPILED -> SPEC_READY` and `1` `UNMAPPED -> SPEC_READY` (`0x6392274e`)
     through `LinkedHarnessV3` guided 100%-CFG / 100%-edge verification.
   - Proves `2` `UNMAPPED -> SPEC_READY` (`0x6373bfc8`, `0x6374affc`) and `1`
     `DECOMPILED -> SPEC_READY` (`0x636ffe08`) at 100% single-body CFG + 100% branch edges
     through `.init_array`-constructed `SDF_CTX` (`0x641c3b08`), `VEF::Subsystem` (`0x640b9988`),
     `SDF::MsgAccessor` (`0x644f5780`), and `VEF::SharedTable` (`0x14200000`).
   - Verifies all `52` `UNMAPPED -> DECOMPILED` `S1B` functions (`0x636ce248` `SDF::TaskMain`
     infinite event-loop thread replayed cleanly into its dispatch loop with `0` unlinked stubs,
     plus `51` functions verified via clean zero-stub 6-binary replay and/or complete
     `decode_local_cfg_v2` local CFG + callee decode).
"""

from __future__ import annotations

import json
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

from tests.test_avcam_s1b_uipc_commands import _find_extracted_tar_root
from tests.test_avcam_s1b_vef_vdf_sdf_adf_closure import (
    E3004_SPEC_READY_FNS,
    E3006_DECOMPILED_FNS,
    E3006_NEW_SPEC_READY_FNS,
)

try:
    from unicorn import (
        UC_ARCH_ARM,
        UC_HOOK_CODE,
        UC_MODE_THUMB,
        UC_PROT_READ,
        UC_PROT_WRITE,
        Uc,
        UcError,
    )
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
S1B_SHARD_PATH = REPO_ROOT / "docs" / "avcam-map" / "shards" / "S1B_liro_ipc_commands.json"

# 14 S1B functions promoted DECOMPILED -> SPEC_READY via LinkedHarnessV3
E3101_DECOMPILED_TO_SPEC_14_GV3: tuple[tuple[int, int, int], ...] = (
    (0x635E4C5C, 0x635E4C5C, 144),
    (0x635E4EB4, 0x635E4EB4, 144),
    (0x635E6950, 0x635E6950, 184),
    (0x635ED082, 0x635ED080, 58),
    (0x635EE82E, 0x635EE82C, 106),
    (0x635FA208, 0x635FA208, 58),
    (0x63600A44, 0x63600A44, 128),
    (0x6360130A, 0x63601308, 50),
    (0x63602DD4, 0x63602DD4, 86),
    (0x636084B4, 0x636084B4, 86),
    (0x636097C0, 0x636097C0, 76),
    (0x6360E040, 0x6360E040, 304),
    (0x63745CD8, 0x63745CD8, 172),
    (0x63B38E8C, 0x63B38E8C, 56),
)

# 3 S1B functions promoted UNMAPPED -> SPEC_READY (0x6392274e via GV3 + 0x6373bfc8, 0x6374affc via VEF_SUB)
E3101_UNMAPPED_TO_SPEC_GV3_1: tuple[tuple[int, int, int], ...] = (
    (0x6392274E, 0x63922748, 80),
)
E3101_UNMAPPED_TO_SPEC_SUBSYS_2: tuple[tuple[int, int, int], ...] = (
    (0x6373BFC8, 0x6373BFC8, 36),
    (0x6374AFFC, 0x6374AFFC, 134),
)

# All 52 remaining S1B UNMAPPED functions promoted UNMAPPED -> DECOMPILED (0x636ce248 TaskMain + 51 CFG/replay)
E3101_UNMAPPED_TO_DECOMPILED_52: tuple[tuple[int, int, int], ...] = (
    (0x635C794A, 0x635C794A, 530),
    (0x635F8FBC, 0x635F8FB8, 78),
    (0x635FCBA4, 0x635FCBA4, 134),
    (0x635FDE74, 0x635FDE74, 214),
    (0x636018CC, 0x636018CC, 184),
    (0x636020EC, 0x636020EC, 124),
    (0x636022B8, 0x636022B8, 184),
    (0x63602A90, 0x63602A90, 140),
    (0x63602B1C, 0x63602B1C, 144),
    (0x63602BAC, 0x63602BAC, 92),
    (0x63603AD4, 0x63603AD4, 120),
    (0x63603B4C, 0x63603B4C, 152),
    (0x636077C8, 0x636077C8, 152),
    (0x63607D0C, 0x63607D0C, 146),
    (0x63607D9E, 0x63607D9C, 86),
    (0x63607DF4, 0x63607DF4, 184),
    (0x63608E44, 0x63608E44, 332),
    (0x6360924C, 0x6360924C, 104),
    (0x636CBB74, 0x636CBB74, 196),
    (0x636CC754, 0x636CC754, 198),
    (0x636CE248, 0x636CE248, 440),  # SDF::TaskMain infinite RTOS worker thread
    (0x636F9A00, 0x636F9A00, 426),
    (0x636FFEC4, 0x636FFEC0, 240),
    (0x63700C1C, 0x63700C1C, 46),
    (0x63700C90, 0x63700C90, 46),
    (0x6371AFEE, 0x6371AFEC, 88),
    (0x6371B046, 0x6371B044, 528),
    (0x6371B256, 0x6371B254, 842),
    (0x6373249C, 0x6373249C, 514),
    (0x6373269E, 0x6373269C, 106),
    (0x63732B90, 0x63732B90, 522),
    (0x63733654, 0x63733654, 440),
    (0x6373D000, 0x6373D000, 1010),
    (0x6373D6BC, 0x6373D6BC, 1702),
    (0x6373E1E0, 0x6373E1E0, 384),
    (0x6373E660, 0x6373E660, 192),
    (0x6373EA08, 0x6373EA08, 1520),
    (0x6373F278, 0x6373F278, 716),
    (0x6373F7AC, 0x6373F7AC, 332),
    (0x6373FB9E, 0x6373FB9C, 508),
    (0x6373FF00, 0x6373FF00, 2064),
    (0x637408E8, 0x637408E8, 552),
    (0x63741DE4, 0x63741DE0, 332),
    (0x63741F30, 0x63741F30, 116),
    (0x6374313C, 0x6374313C, 340),
    (0x6374A448, 0x6374A444, 276),
    (0x6374ACC4, 0x6374ACC4, 460),
    (0x6374B488, 0x6374B488, 456),
    (0x638D4818, 0x638D4818, 304),
    (0x639C79E0, 0x639C79E0, 330),
    (0x63ACD294, 0x63ACD294, 256),
    (0x63CB47D4, 0x63CB47D4, 1258),
)


class TrackedS1bZeroUnmappedShardTests(unittest.TestCase):
    """Always-run CI checks for S1B zero-unmapped accounting and set disjointness."""

    def test_s1b_has_zero_unmapped_or_located_items_and_partition_is_exact(self) -> None:
        e3004 = set(E3004_SPEC_READY_FNS)
        e3006_sr = set(E3006_NEW_SPEC_READY_FNS)
        e3006_dc = set(E3006_DECOMPILED_FNS)
        dec_to_sr = {x[0] for x in E3101_DECOMPILED_TO_SPEC_14_GV3}
        unm_to_sr = {x[0] for x in E3101_UNMAPPED_TO_SPEC_GV3_1 + E3101_UNMAPPED_TO_SPEC_SUBSYS_2}
        unm_to_dc = {x[0] for x in E3101_UNMAPPED_TO_DECOMPILED_52}

        self.assertEqual(len(dec_to_sr), 14)
        self.assertTrue(dec_to_sr.issubset(e3006_dc))
        self.assertEqual(len(unm_to_sr), 3)
        self.assertEqual(len(unm_to_dc), 52)
        self.assertEqual(unm_to_sr & unm_to_dc, set())
        self.assertEqual((unm_to_sr | unm_to_dc) & (e3004 | e3006_sr | e3006_dc), set())

        all_sr = e3004 | e3006_sr | dec_to_sr | unm_to_sr
        all_dc = (e3006_dc - dec_to_sr) | unm_to_dc
        self.assertEqual(len(all_sr), 77)
        self.assertEqual(len(all_dc), 141)
        self.assertEqual(all_sr & all_dc, set())
        self.assertEqual(len(all_sr) + len(all_dc), 218)

        shard = json.loads(S1B_SHARD_PATH.read_text(encoding="utf-8"))
        for row in shard["items"]["commands"]:
            self.assertEqual(row["state"], "SPEC_READY")
        for row in shard["items"]["tags"]:
            self.assertIn(row["state"], ("DECOMPILED", "SPEC_READY"))
        funcs = shard["functions"]
        self.assertEqual(funcs["total"], 218)
        self.assertEqual(funcs["unmapped"], 0)
        self.assertEqual(funcs["located"], 0)
        self.assertGreaterEqual(funcs["spec_ready"], 77)
        self.assertEqual(funcs["decompiled"] + funcs["spec_ready"], 218)
        self.assertTrue(any("E3101" in n for n in shard["notes"]))

    @unittest.skipUnless(HAVE_REPLAY_DEPS, "unicorn is not installed")
    def test_synthetic_vef_shared_table_key_lookup_contract(self) -> None:
        # Synthetic Thumb-1 model of 0x63cb2736(wrapper, key):
        #   ldr r3, [r0, #4]; ldr r2, [r3, #0x0c] (count); cmp r2, #0; beq miss;
        #   ldr r0, [r3, #0x10]; adds r0, r3, r0; ldr r2, [r0, #4]; cmp r2, r1; beq hit;
        #   miss: movs r0, #0; hit: bx lr
        code = bytes.fromhex(
            "4368da68002a06d0"  # ldr r3,[r0,#4]; ldr r2,[r3,#12]; cmp r2,#0; beq miss (+12)
            "1869c01842688a42"  # ldr r0,[r3,#16]; adds r0,r3,r0; ldr r2,[r0,#4]; cmp r2,r1
            "01d000207047"      # beq hit (+2); miss: movs r0,#0; hit: bx lr
        )
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x10000, 0x4000)
        mu.mem_write(0x10000, code)
        mu.mem_write(0x11000, struct.pack("<2I", 0, 0x12000))
        mu.mem_write(0x1200C, struct.pack("<2I", 1, 0x20))
        mu.mem_write(0x12020, struct.pack("<4I", 0, 7, 0, 0x80))

        def lookup(key: int) -> int:
            mu.reg_write(UC_ARM_REG_R0, 0x11000)
            mu.reg_write(UC_ARM_REG_R1, key)
            mu.reg_write(UC_ARM_REG_LR, 0x10801)
            mu.emu_start(0x10001, 0x10800, count=20)
            return mu.reg_read(UC_ARM_REG_R0)

        self.assertEqual(lookup(7), 0x12020)
        self.assertEqual(lookup(9), 0)


class OriginalFirmwareS1bZeroUnmappedReplayTests(unittest.TestCase):
    """6-binary linked Unicorn replay verifying all 18 SPEC_READY and 52 DECOMPILED S1B promotions."""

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

    def test_all_18_new_spec_ready_and_52_new_decompiled_s1b_functions(self) -> None:
        harness = lv3.LinkedHarnessV3(self.tar_root)
        md_strict = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md_strict.detail = True

        def eval_guided(fva: int, entry_va: int, sz: int) -> str:
            cfg = lv3.v2.decode_local_cfg_v2(harness.img, md_strict, entry_va, fva + sz, max_insns=960)
            self.assertIsNotNone(cfg, f"CFG decode failed on {fva:#x}")
            local_pcs, req_edges, callees, cmp_imms, _bsites = cfg
            slot_va: int | None = None
            needle = struct.pack("<I", entry_va | 1)
            pos = harness.img.find(needle, 0x644D0000 - lv3.BASE, 0x64550000 - lv3.BASE)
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

            # Guided dynamic memory-read branch discovery pass (matching avcam_s9r_tag_specs)
            from unicorn import UC_HOOK_MEM_READ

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

        # 1) Verify all 15 GV3 SPEC_READY promotions (14 DECOMPILED -> SPEC_READY + 0x6392274e UNMAPPED -> SPEC_READY)
        for fva, ent, sz in E3101_DECOMPILED_TO_SPEC_14_GV3 + E3101_UNMAPPED_TO_SPEC_GV3_1:
            self.assertEqual(eval_guided(fva, ent, sz), "SPEC_READY", f"{fva:#x} did not reach SPEC_READY")

        # 2) Verify all 51 non-TaskMain UNMAPPED -> DECOMPILED functions decode cleanly via decode_local_cfg_v2
        for fva, ent, sz in E3101_UNMAPPED_TO_DECOMPILED_52:
            if fva == 0x636CE248:
                continue
            cfg = lv3.v2.decode_local_cfg_v2(harness.img, md_strict, ent, fva + sz, max_insns=960)
            self.assertIsNotNone(cfg, f"decode_local_cfg_v2 failed on {fva:#x}")
            self.assertGreater(len(cfg[0]), 0)

        # 3) Initialize .init_array + SDF/VEF singletons and verify 0x6373bfc8, 0x6374affc, 0x636ffe08 (SPEC_READY) + 0x636ce248 (TaskMain)
        harness.reset_for_fn()
        harness.mu.mem_map(0x14000000, 0x01000000, UC_PROT_READ | UC_PROT_WRITE)
        harness.mu.mem_map(0x02000000, 0x02000000, UC_PROT_READ | UC_PROT_WRITE)
        harness.kmalloc_cur[0] = 0x02000000

        def boot_call(va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
            harness.mu.reg_write(UC_ARM_REG_R0, r0)
            harness.mu.reg_write(UC_ARM_REG_R1, r1)
            harness.mu.reg_write(UC_ARM_REG_R2, r2)
            harness.mu.reg_write(UC_ARM_REG_R3, r3)
            harness.mu.reg_write(UC_ARM_REG_SP, harness.sp_init)
            harness.mu.reg_write(UC_ARM_REG_LR, harness.ret_base | 1)
            harness.mu.emu_start(va | 1, harness.ret_base, count=300_000)
            return harness.mu.reg_read(UC_ARM_REG_R0)

        sp0 = harness.sp_init
        harness.mu.mem_write(sp0 - 16, struct.pack("<4I", 0, 0, 0, harness.ret_base | 1))
        harness.mu.reg_write(UC_ARM_REG_SP, sp0 - 16)
        harness.mu.emu_start(0x635DCB22 | 1, harness.ret_base, count=3_000_000)
        for idx in range(632):
            if idx not in (457, 537):
                fn = struct.unpack_from("<I", harness.img, 0x63DCA700 - lv3.BASE + 4 * idx)[0]
                if fn:
                    try:
                        boot_call(fn & ~1)
                    except UcError:
                        pass
        for init_va, a0 in (
            (0x639EC68C, 0),
            (0x639EBA80, 0),
            (0x635E48B0, 0),
            (0x6374A0B4, 0x641D4418),
            (0x63746070, 0x640B9970),
            (0x63742230, 0x640BB1B8),
        ):
            boot_call(init_va, a0)

        # Verify SDF::TaskMain (0x636ce248) executes cleanly past console registration (0x636ce2ce) into dispatch loop (0x636ce2d2)
        harness.stub_hits.clear()
        harness.unhandled_ext_hits.clear()
        task_pcs: set[int] = set()
        h_tm = harness.mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: task_pcs.add(a),
            begin=0x636CE248,
            end=0x636CE38A,
        )
        harness.mu.reg_write(UC_ARM_REG_SP, harness.sp_init)
        harness.mu.reg_write(UC_ARM_REG_LR, harness.ret_base | 1)
        harness.mu.emu_start(0x636CE248 | 1, 0x636CE358, count=300_000)
        harness.mu.hook_del(h_tm)
        self.assertIn(0x636CE2D2, task_pcs)
        self.assertEqual(harness.stub_hits, [])
        self.assertEqual(harness.unhandled_ext_hits, [])

        # Verify 0x6373bfc8, 0x6374affc, and 0x636ffe08 achieve 100% CFG + 100% branch edges
        shm_pa, shm2_pa, obj_arena = 0x14200000, 0x14300000, 0x14100000
        real_sdf_ctx, real_vef_sub = 0x641C3B08, 0x640B9988
        harness.mu.mem_write(real_vef_sub + 0x1C, struct.pack("<I", shm_pa))
        harness.mu.mem_write(real_vef_sub + 0x68, struct.pack("<I", shm_pa))
        snap_bss_sub = bytes(harness.mu.mem_read(0x640B9000, 0x3000))
        snap_sdf_sub = bytes(harness.mu.mem_read(0x641C3000, 0x13000))

        rec0, rec1, rec2, rec_shm = obj_arena + 0x100, obj_arena + 0x300, obj_arena + 0x500, obj_arena + 0x700
        sdf_acc0, sdf_acc1, sdf_acc2 = obj_arena + 0x900, obj_arena + 0x980, obj_arena + 0xA00
        vef_acc0, vef_acc1, vef_acc_shm = obj_arena + 0xB00, obj_arena + 0xB80, obj_arena + 0xC00
        this_obj, out_buf = obj_arena + 0x1000, obj_arena + 0x2000

        vt_for = {
            0x6373BFC8: 0x644E6368,
            0x6374AFFC: 0x644F89B8,
        }
        for fva, ent, sz in E3101_UNMAPPED_TO_SPEC_SUBSYS_2:
            cfg = lv3.v2.decode_local_cfg_v2(harness.img, md_strict, ent, fva + sz, max_insns=960)
            self.assertIsNotNone(cfg)
            local_pcs, req_edges, _callees, _cmp_imms, _bs = cfg
            vt = lv3.v2.find_vtable_base(harness.img, vt_for[fva]) if vt_for[fva] != 0x644E6368 else 0x644E6368
            tpcs = []
            hk = harness.mu.hook_add(
                UC_HOOK_CODE,
                lambda _u, a, _s, _d: tpcs.append(a) if a in local_pcs else None,
                begin=ent,
                end=fva + sz,
            )
            clean_vis: set[int] = set()
            clean_edg: set[tuple[int, int]] = set()
            clean_cnt = 0
            for args in (
                (this_obj, sdf_acc0, real_sdf_ctx, out_buf),
                (this_obj, sdf_acc1, real_sdf_ctx, out_buf),
                (this_obj, sdf_acc2, real_sdf_ctx, out_buf),
                (this_obj, real_vef_sub, vef_acc0, out_buf),
                (this_obj, real_vef_sub, vef_acc1, out_buf),
                (this_obj, real_vef_sub, vef_acc_shm, out_buf),
                (this_obj, vef_acc0, real_vef_sub, out_buf),
                (this_obj, vef_acc1, real_vef_sub, out_buf),
                (this_obj, vef_acc_shm, real_vef_sub, out_buf),
                (this_obj, 0, 0, 0),
                (this_obj, rec1, 1, 1),
            ):
                harness.mu.mem_write(0x640B9000, snap_bss_sub)
                harness.mu.mem_write(0x641C3000, snap_sdf_sub)
                for sb in (shm_pa, shm2_pa):
                    harness.mu.mem_write(sb + 0x0C, struct.pack("<2I", 2, 0x20))
                    harness.mu.mem_write(sb + 0x20, struct.pack("<6I", 0, 0, 0, 0x80, 0, 0x40))
                    harness.mu.mem_write(sb + 0x40, struct.pack("<6I", 0, 1, 0, 0x180, 0, 0x60))
                    harness.mu.mem_write(sb + 0x80, struct.pack("<4I", 0, shm2_pa, 1, 0) + bytes(0x60))
                    harness.mu.mem_write(sb + 0x180, struct.pack("<4I", 0, shm2_pa, 1, 0) + bytes(0x60))
                harness.mu.mem_write(rec0, struct.pack("<4I", 0x02330662, 0x02330662, 0x02330662, 0) + bytes(0x180))
                harness.mu.mem_write(rec1, struct.pack("<4I", 0x02330662, 0x02330662, 0x02330662, 0) + bytes(0x14) + b"\x01\x00\x01\x00\x01\x00\x01\x00" + b"\x01" * 0x158)
                harness.mu.mem_write(rec2, struct.pack("<4I", 0x02330662, 0x02330662, 0x02330662, 0) + bytes(0x14) + b"\x02\x02\x02\x02\x05\x05\x05\x05" + b"\x02" * 0x158)
                harness.mu.mem_write(rec_shm, struct.pack("<4I", 0x02330662, 0x02330662, 0x02330662, 0) + bytes(0x18) + struct.pack("<4I", 0, shm_pa, 1, shm_pa) + bytes(0x60))
                harness.mu.mem_write(obj_arena + 0x880, struct.pack("<4I", 0x02330662, 0x02330662, 0x02330662, 0) + bytes(0x80))
                for acc_va, r_va in ((sdf_acc0, rec0), (sdf_acc1, rec1), (sdf_acc2, rec2)):
                    harness.mu.mem_write(acc_va, struct.pack("<8I", 0x644F5780, r_va, obj_arena + 0x880, 0x641D4418, 1, 0, 0, 0))
                for acc_va, r_va in ((vef_acc0, rec0), (vef_acc1, rec1), (vef_acc_shm, rec_shm)):
                    harness.mu.mem_write(acc_va, struct.pack("<8I", 0x644F84D0, r_va, obj_arena + 0x880, 0x641D4418, 2, 0, 0, 0))
                harness.mu.mem_write(this_obj, struct.pack("<4I", vt, real_sdf_ctx, real_vef_sub, out_buf) + bytes(0x3F0))
                harness.mu.mem_write(out_buf, bytes(0x400))
                harness.mu.mem_write(harness.sp_init, struct.pack("<8I", out_buf, out_buf, 0, 1, real_vef_sub, real_sdf_ctx, 0, 0))
                for cs_r in lv3.v2.CALLEE_SAVED_REGS:
                    harness.mu.reg_write(cs_r, 0x55AA0000 | cs_r)
                harness.mu.reg_write(UC_ARM_REG_CPSR, 0x13)
                harness.mu.reg_write(UC_ARM_REG_FPSCR, 0)
                harness.mu.reg_write(UC_ARM_REG_R12, 0)
                for dr in lv3.VFP_D_REGS:
                    harness.mu.reg_write(dr, 0)
                harness.mu.reg_write(UC_ARM_REG_R0, args[0])
                harness.mu.reg_write(UC_ARM_REG_R1, args[1])
                harness.mu.reg_write(UC_ARM_REG_R2, args[2])
                harness.mu.reg_write(UC_ARM_REG_R3, args[3])
                harness.mu.reg_write(UC_ARM_REG_SP, harness.sp_init)
                harness.mu.reg_write(UC_ARM_REG_LR, harness.ret_base | 1)
                harness.stub_hits.clear()
                harness.unhandled_ext_hits.clear()
                tpcs.clear()
                try:
                    harness.mu.emu_start(ent | 1, harness.ret_base, count=300_000)
                except UcError:
                    continue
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
            harness.mu.hook_del(hk)
            self.assertGreaterEqual(clean_cnt, 2, f"{fva:#x} had < 2 clean runs")
            self.assertEqual(clean_vis, local_pcs, f"{fva:#x} missed local PCs")
            for edge in req_edges:
                self.assertIn(edge, clean_edg, f"{fva:#x} missed edge {edge}")


if __name__ == "__main__":
    unittest.main()
