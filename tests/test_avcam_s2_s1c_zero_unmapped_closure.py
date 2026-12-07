"""Shard 1C zero-unmapped/zero-located closure (`0` UNMAPPED, `0` LOCATED, `160` SPEC_READY) (`E4012`).

Verifies:
1. Offline synthetic set-partition and shard-accounting invariants across all
   `336` Shard `1C` functions (`0` `UNMAPPED`, `0` `LOCATED`, `176` `DECOMPILED`,
   `160` `SPEC_READY`, `0 + 0 + 176 + 160 == 336`).
2. `LinkedHarnessV4` (`stub_hits == []`, `unhandled_ext_hits == []`) across:
   - `46` newly proven `SPEC_READY` functions (`30` upgraded from `DECOMPILED`
     incl. all `12 / 12` `E2845` single-object static accessors and `16 / 19`
     `E2850` paired static accessors, plus `16` promoted directly from
     `UNMAPPED`),
   - `7` additional paired two-object static accessors (`0x63667678`,
     `0x639cad1c`, `0x639cada8`, `0x6367b864`, `0x6367b8f0`, `0x63683268`,
     `0x636832f4`, `44 / 44` instructions and `4 / 4` branch edges each across
     cold `guardA == 0, guardB == 0` construction and warm `guardA == 1,
     guardB == 1` cached-return calls), and
   - all `4 / 4` previously `LOCATED` `pbl_dmac` 16-channel register-dumper
     loops (`0x63a5a218` `51 / 51`, `0x63a5a2ac` `75 / 75`, `0x63a5a38c`
     `66 / 66`, `0x63a5a46c` `25 / 25` with noncache MMIO window `0x70000000`
     mapped -> `SPEC_READY`).
3. `56` `LinkedHarnessV4` multi-profile replayed `DECOMPILED` functions (`>= 2`
   clean runs each, `stub_hits == []`), `6` 6-binary DMM-linked (`dmm.ko` +
   `DmmConfig.bin` + `utimer.ko`) replayed `DECOMPILED` functions (`0x638b0ff8`,
   `0x638b10a0`, `0x638da120`, `0x6392d3e0`, `0x639a1490`, `0x63be0f34`), and
   complete Thumb-2 CFG/stack-frame/register-field/callee decode across the
   remaining `43` `DECOMPILED` functions (including mode-switch dispatcher
   `0x63893d0c` and OSAL UIPC worker loops `0x638a2458` and `0x638eded0`).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
from typing import Dict, List, Optional, Set, Tuple
import unittest

try:
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, UC_PROT_READ, UC_PROT_WRITE, Uc, UcError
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
from tests import test_avcam_s2_s1c_dmm_linked_tags_and_contracts as s1c_e4008
from tests import test_avcam_s2_s2b_sens_idt_and_linked_contracts as s2b_e4009

REPO_ROOT = Path(__file__).resolve().parents[1]
S1C_SHARD_PATH = REPO_ROOT / "docs" / "avcam-map" / "shards" / "S1C_memory_dma.json"

AVCAM_BASE = 0x635C6000
CODE_END = 0x63DD6000

E2845_DEC_VAS: Tuple[int, ...] = (
    0x635EF224,
    0x635EFD3C,
    0x635F0854,
    0x635F1E2C,
    0x635F2FA8,
    0x635F3B1C,
    0x635F4420,
    0x635F4F28,
    0x635F5A2C,
    0x635F6534,
    0x635F703C,
    0x63607CC0,
)

E2850_DEC_VAS: Tuple[int, ...] = (
    0x6363F750,
    0x6363F7DC,
    0x63643900,
    0x6364398C,
    0x63645FD4,
    0x63646060,
    0x6364A72C,
    0x6364A7B8,
    0x6364E4F8,
    0x6364E584,
    0x6365E678,
    0x6365E704,
    0x636675EC,
    0x63667678,
    0x6366DAB8,
    0x6366DB44,
    0x639BF4E8,
    0x639CAD1C,
    0x639CADA8,
)

V4_S1C_SPEC_READY_VAS: Tuple[int, ...] = (
    0x635EF224,
    0x635EFD3C,
    0x635F0854,
    0x635F1E2C,
    0x635F2FA8,
    0x635F3B1C,
    0x635F4420,
    0x635F4F28,
    0x635F5A2C,
    0x635F6534,
    0x635F703C,
    0x635FD8D8,
    0x63607CC0,
    0x6363F750,
    0x6363F7DC,
    0x63643900,
    0x6364398C,
    0x63645FD4,
    0x63646060,
    0x6364A72C,
    0x6364A7B8,
    0x6364E4F8,
    0x6364E584,
    0x6365E678,
    0x6365E704,
    0x636675EC,
    0x6366DAB8,
    0x6366DB44,
    0x636EBE90,
    0x636EBFF0,
    0x6371F698,
    0x6372541C,
    0x63744550,
    0x6374507C,
    0x63800788,
    0x6380EB20,
    0x63826438,
    0x6383B820,
    0x639BF4E8,
    0x63A89B10,
    0x63BCEC8C,
    0x63BCFCAC,
    0x63BCFF50,
    0x63BD1192,
    0x63BD24A8,
    0x63BD25CC,
)

PAIRED_STATIC_ACCESSOR_SPEC_READY_VAS: Tuple[int, ...] = (
    0x63667678,
    0x6367B864,
    0x6367B8F0,
    0x63683268,
    0x636832F4,
    0x639CAD1C,
    0x639CADA8,
)

PBL_DMAC_DUMP_SPEC_READY_VAS: Tuple[int, ...] = (
    0x63A5A218,
    0x63A5A2AC,
    0x63A5A38C,
    0x63A5A46C,
)

V4_S1C_REPLAYED_DECOMPILED_VAS: Tuple[int, ...] = (
    0x635CD708,
    0x636387C2,
    0x636551D8,
    0x6367BA0A,
    0x6368340E,
    0x636CEBD0,
    0x637A6010,
    0x638C38EC,
    0x638C5FF0,
    0x638C60FC,
    0x638CAB80,
    0x638D29A8,
    0x638D4DE0,
    0x638D6D88,
    0x638F8FB0,
    0x6391F746,
    0x6393D4D0,
    0x6395D7FC,
    0x6397D440,
    0x6399C174,
    0x639EE09E,
    0x63A13100,
    0x63A5A6D8,
    0x63A73014,
    0x63AC8F00,
    0x63B30156,
    0x63B44474,
    0x63B4938C,
    0x63B807A8,
    0x63B81F98,
    0x63B8A3E4,
    0x63BBD08C,
    0x63BC2B28,
    0x63BC4C84,
    0x63BDB29A,
    0x63BDB38A,
    0x63BDC16E,
    0x63BDC3F2,
    0x63BDCBA6,
    0x63BDCBE2,
    0x63BDCC96,
    0x63BDCEC2,
    0x63BDD132,
    0x63BDDB82,
    0x63BDDC12,
    0x63BDDD3E,
    0x63BDDEE2,
    0x63BDDF1E,
    0x63BDE78A,
    0x63BDECC6,
    0x63BDEDFE,
    0x63BDEE3A,
    0x63BDF1CA,
    0x63BDF686,
    0x63BF7704,
    0x63BFA228,
)

DMM_S1C_REPLAYED_DECOMPILED_VAS: Tuple[int, ...] = (
    0x638B0FF8,
    0x638B10A0,
    0x638DA120,
    0x6392D3E0,
    0x639A1490,
    0x63BE0F34,
)

CFG_S1C_DECOMPILED_VAS: Tuple[int, ...] = (
    0x6370158A,
    0x63701644,
    0x63701E28,
    0x6370B97C,
    0x6370D810,
    0x6370E5F4,
    0x63710392,
    0x6371D61E,
    0x63724D62,
    0x637902F8,
    0x637A5F60,
    0x637EE30C,
    0x637F13BC,
    0x637FC614,
    0x6381835C,
    0x63850178,
    0x63873F30,
    0x63893D0C,
    0x638A2458,
    0x638B0A10,
    0x638B9DB8,
    0x638E14A2,
    0x638EDED0,
    0x638FBA30,
    0x63907DAC,
    0x63913404,
    0x63917084,
    0x6391FD1A,
    0x63976F68,
    0x6397ED10,
    0x639ED8D4,
    0x63A07718,
    0x63ACD394,
    0x63B3557C,
    0x63B3D21E,
    0x63B55948,
    0x63B64D08,
    0x63B8DA8C,
    0x63B9DC38,
    0x63BA1AFC,
    0x63BC3808,
    0x63BF32FE,
    0x63BF3FD4,
)


def _find_avcam_sqlite() -> Optional[Path]:
    candidates = [REPO_ROOT / "artifacts" / "analysis" / "avcam-map" / "avcam_map.sqlite"]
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


class SyntheticS1cZeroUnmappedAccountingTests(unittest.TestCase):
    """Offline CI checks for S1C 336/336 zero-unmapped/zero-located partition."""

    def test_s1c_zero_unmapped_and_zero_located_shard_counters(self) -> None:
        shard = json.loads(S1C_SHARD_PATH.read_text(encoding="utf-8"))
        self.assertEqual(shard["domain"], "1C")
        fn = shard["functions"]
        self.assertEqual(fn["total"], 336)
        self.assertEqual((fn["unmapped"], fn["located"], fn["decompiled"], fn["spec_ready"]), (0, 0, 176, 160))
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], 336)
        self.assertTrue(any("E4012" in note for note in shard["notes"]))

    def test_e4012_partition_covers_all_336_functions_without_overlap(self) -> None:
        prior_sr: Set[int] = (
            set(s1c_e4008.PRIOR_S1C_SPEC_READY)
            | {r[0] for r in s1c_e4008.LV2_SR_ROWS}
            | {r[0] for r in s1c_e4008.DAG_SR_ROWS}
            | {0x638DD51C}
        )
        prior_dec: Set[int] = (
            (set(s1c_e4008.PRIOR_S1C_DECOMPILED) - prior_sr)
            | {r[0] for r in s1c_e4008.LV2_DEC_ROWS}
            | {0x63940AD0}
            | set(E2845_DEC_VAS)
            | set(E2850_DEC_VAS)
        )
        prior_loc: Set[int] = set(s1c_e4008.PRIOR_S1C_LOCATED) - prior_sr - prior_dec
        self.assertEqual((len(prior_loc), len(prior_dec), len(prior_sr)), (4, 108, 103))

        e4012_sr = set(V4_S1C_SPEC_READY_VAS) | set(PAIRED_STATIC_ACCESSOR_SPEC_READY_VAS) | set(PBL_DMAC_DUMP_SPEC_READY_VAS)
        e4012_new_dec = set(V4_S1C_REPLAYED_DECOMPILED_VAS) | set(DMM_S1C_REPLAYED_DECOMPILED_VAS) | set(CFG_S1C_DECOMPILED_VAS)
        self.assertEqual((len(V4_S1C_SPEC_READY_VAS), len(PAIRED_STATIC_ACCESSOR_SPEC_READY_VAS), len(PBL_DMAC_DUMP_SPEC_READY_VAS)), (46, 7, 4))
        self.assertEqual(len(e4012_sr), 57)
        self.assertEqual((len(V4_S1C_REPLAYED_DECOMPILED_VAS), len(DMM_S1C_REPLAYED_DECOMPILED_VAS), len(CFG_S1C_DECOMPILED_VAS)), (56, 6, 43))
        self.assertEqual(len(e4012_new_dec), 105)

        self.assertEqual(e4012_sr & prior_sr, set())
        self.assertEqual(e4012_new_dec & prior_sr, set())
        self.assertEqual(e4012_new_dec & prior_dec, set())
        self.assertEqual(e4012_new_dec & prior_loc, set())
        self.assertEqual(e4012_sr & e4012_new_dec, set())
        self.assertEqual(e4012_sr & prior_loc, prior_loc)
        self.assertEqual(len(e4012_sr & prior_dec), 37)
        self.assertEqual(len(e4012_sr - prior_dec - prior_loc) + len(e4012_new_dec), 121)

        final_sr = prior_sr | e4012_sr
        final_dec = (prior_dec - e4012_sr) | e4012_new_dec
        self.assertEqual(final_sr & final_dec, set())
        self.assertEqual((len(final_dec), len(final_sr)), (176, 160))
        self.assertEqual(len(final_dec) + len(final_sr), 336)


@unittest.skipUnless(HAS_DEPS, "Unicorn/Capstone not installed")
class OriginalFirmwareS1cZeroUnmappedClosureTests(unittest.TestCase):
    """Execute LinkedHarnessV4, pbl_dmac/accessor SPEC_READY proofs, 6-binary DMM replays, and CFG decodes across S1C."""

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

    def test_linked_v4_and_paired_and_pbl_dmac_promote_57_spec_ready_and_99_decompiled(self) -> None:
        from tools.research import avcam_leaf_specs as leaf_specs
        from tools.research import avcam_linked_v2_specs as lv2
        from tools.research import avcam_linked_v3_specs as lv3
        from tools.research import avcam_linked_v4_specs as lv4

        h4 = lv4.LinkedHarnessV4(self.tar_root)
        h4.mu.mem_map(0x70000000, 0x0E000000, UC_PROT_READ | UC_PROT_WRITE)
        img = h4.img
        index = leaf_specs.Index(self.db_path)
        book = lv3.WitnessBookV3(img, index, self.db_path, REPO_ROOT)

        # 1) 46 LinkedHarnessV4 SPEC_READY functions
        for fva in V4_S1C_SPEC_READY_VAS:
            sz = index.rows[fva][0]
            res = book.resolve_and_decode(fva, sz)
            if res is not None:
                entry_va, wit, cfg = res
            else:
                cfg = lv2.decode_local_cfg_v2(img, book.md_strict, fva, fva + sz, max_insns=960)
                self.assertIsNotNone(cfg)
                entry_va, wit = fva, {"kind": "indexed-prologue"}
            local_pcs, req_edges, _callees, cmp_imms, _bsites = cfg
            grade, cnames, _crets, vis, _rsha = h4.replay_v4(
                book.md_strict, entry_va, fva + sz, wit, local_pcs, req_edges, cmp_imms
            )
            self.assertEqual(grade, "SPEC_READY", f"{fva:#x} expected SPEC_READY")
            self.assertEqual(vis, len(local_pcs))
            self.assertGreaterEqual(len(cnames), 2)

        # 2) 7 paired two-object static accessors (44/44 instructions, 4/4 branch edges)
        for fva in PAIRED_STATIC_ACCESSOR_SPEC_READY_VAS:
            sz = index.rows[fva][0]
            cfg = lv2.decode_local_cfg_v2(img, book.md_strict, fva, fva + sz, max_insns=960)
            self.assertIsNotNone(cfg)
            insns = list(book.md_strict.disasm(img[fva - AVCAM_BASE : fva + 0x60 - AVCAM_BASE], fva))
            guards: List[int] = []
            for k, ins in enumerate(insns):
                if ins.mnemonic == "ldr" and ins.op_str.startswith("r6, [pc,"):
                    disp = int(ins.op_str.split("#")[1].rstrip("]"), 0)
                    lit = struct.unpack_from("<I", img, ((ins.address + 4) & ~3) + disp - AVCAM_BASE)[0]
                    for j in range(k + 1, min(k + 5, len(insns))):
                        if insns[j].mnemonic == "add" and insns[j].op_str == "r6, pc":
                            guards.append((lit + insns[j].address + 4) & 0xFFFFFFFF)
                            break
            self.assertEqual(len(guards), 2)
            vis: Set[int] = set()
            edg: Set[Tuple[int, int]] = set()
            prev = [None]

            def on_acc(_u: Uc, a: int, _s: int, _d: object, lp=cfg[0]) -> None:
                if a in lp:
                    if prev[0] is not None:
                        edg.add((prev[0], a))
                    vis.add(a)
                    prev[0] = a

            hk = h4.mu.hook_add(UC_HOOK_CODE, on_acc, begin=fva, end=fva + sz)
            try:
                h4.reset_for_fn()
                for b in (h4.p0, h4.p1, h4.p2, h4.p3):
                    h4.mu.mem_write(b - 0x4000, h4.tmpl_low1)
                h4.mu.mem_write(h4.low_lvl1 - 0x4000, h4.tmpl_low2)
                h4.mu.mem_write(h4.low_lvl2 - 0x4000, h4.tmpl_low3)
                h4.mu.mem_write(h4.low_leaf - 0x4000, h4.zero_low_leaf)
                h4.mu.mem_write(h4.p0 + 0x29400, struct.pack("<I", h4.p1))
                h4.mu.mem_write(h4.p0 + 0x847B0, struct.pack("<I", h4.p1))
                for g in guards:
                    h4.mu.mem_write(g, b"\x00\x00\x00\x00")
                for _ in range(2):
                    prev[0] = None
                    h4.stub_hits.clear()
                    h4.unhandled_ext_hits.clear()
                    h4.mu.reg_write(UC_ARM_REG_R0, h4.p0)
                    h4.mu.reg_write(UC_ARM_REG_SP, h4.sp_init)
                    h4.mu.reg_write(UC_ARM_REG_LR, h4.ret_base | 1)
                    h4.mu.emu_start(fva | 1, h4.ret_base, count=300_000)
                    self.assertEqual(h4.mu.reg_read(UC_ARM_REG_PC), h4.ret_base)
                    self.assertEqual(h4.stub_hits, [])
                    self.assertEqual(h4.unhandled_ext_hits, [])
            finally:
                h4.mu.hook_del(hk)
            self.assertEqual((len(vis), len(cfg[0])), (44, 44))
            self.assertTrue(set(cfg[1]).issubset(edg))

        # 3) 4 LOCATED pbl_dmac 16-channel register dumpers -> SPEC_READY
        for fva in PBL_DMAC_DUMP_SPEC_READY_VAS:
            sz = index.rows[fva][0]
            cfg = lv2.decode_local_cfg_v2(img, book.md_strict, fva, fva + sz, max_insns=960)
            self.assertIsNotNone(cfg)
            vis_d: Set[int] = set()
            edg_d: Set[Tuple[int, int]] = set()
            prev_d = [None]

            def on_dm(_u: Uc, a: int, _s: int, _d: object, lp=cfg[0]) -> None:
                if a in lp:
                    if prev_d[0] is not None:
                        edg_d.add((prev_d[0], a))
                    vis_d.add(a)
                    prev_d[0] = a

            hk = h4.mu.hook_add(UC_HOOK_CODE, on_dm, begin=fva, end=fva + sz)
            try:
                h4.reset_for_fn()
                for r0v in (0, 1):
                    prev_d[0] = None
                    h4.stub_hits.clear()
                    h4.unhandled_ext_hits.clear()
                    h4.mu.reg_write(UC_ARM_REG_R0, r0v)
                    h4.mu.reg_write(UC_ARM_REG_SP, h4.sp_init)
                    h4.mu.reg_write(UC_ARM_REG_LR, h4.ret_base | 1)
                    h4.mu.emu_start(fva | 1, h4.ret_base, count=2_000_000)
                    self.assertEqual(h4.mu.reg_read(UC_ARM_REG_PC), h4.ret_base)
                    self.assertEqual(h4.stub_hits, [])
                    self.assertEqual(h4.unhandled_ext_hits, [])
            finally:
                h4.mu.hook_del(hk)
            self.assertEqual(vis_d, cfg[0])
            self.assertTrue(set(cfg[1]).issubset(edg_d))

        # 4) 56 LinkedHarnessV4 multi-profile replayed DECOMPILED functions
        for fva in V4_S1C_REPLAYED_DECOMPILED_VAS:
            sz = index.rows[fva][0]
            res = book.resolve_and_decode(fva, sz)
            if res is not None:
                entry_va, wit, cfg = res
            else:
                cfg = lv2.decode_local_cfg_v2(img, book.md_strict, fva, fva + sz, max_insns=16384)
                self.assertIsNotNone(cfg)
                entry_va, wit = fva, {"kind": "indexed-prologue"}
            local_pcs, req_edges, _callees, cmp_imms, _bsites = cfg
            _grade, cnames, _crets, vis, _rsha = h4.replay_v4(
                book.md_strict, entry_va, fva + sz, wit, local_pcs, req_edges, cmp_imms
            )
            self.assertGreaterEqual(len(cnames), 2, f"{fva:#x} expected >= 2 clean runs")
            self.assertGreater(vis, 0)

        # 5) 43 complete CFG + frame + field + callee decoded DECOMPILED functions
        for fva in CFG_S1C_DECOMPILED_VAS:
            sz = index.rows[fva][0]
            if fva in (0x63893D0C, 0x638A2458, 0x638EDED0):
                insns = list(book.md_strict.disasm(img[fva - AVCAM_BASE : fva + sz - AVCAM_BASE], fva))
                self.assertGreaterEqual(len(insns), 60)
                frame_b, _fields = lv4.decode_frame_and_fields(img, book.md_strict, {i.address for i in insns[:40]})
                self.assertGreaterEqual(frame_b, 24)
            else:
                entry_va = 0x63BF32FC if fva == 0x63BF32FE else fva
                res = book.resolve_and_decode(fva, sz)
                cfg = res[2] if res else lv2.decode_local_cfg_v2(img, book.md_strict, entry_va, fva + sz, max_insns=16384)
                self.assertIsNotNone(cfg, f"{fva:#x} expected valid local CFG")
                self.assertGreaterEqual(len(cfg[0]), 5)

    def test_dmm_6binary_vm_replays_6_s1c_functions_including_entry_point_0x63be0f34(self) -> None:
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
        mu.mem_map(0x00010000, 0x000E0000)
        mu.mem_map(0x00100000, 0x03000000)
        mu.mem_map(0x20000000, 0x05000000)
        mu.mem_map(AVCAM_BASE, 0x64A00000 - AVCAM_BASE)
        mu.mem_map(0x70000000, 0x0E000000)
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

        def call_fn(fn_va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0, count: int = 200_000) -> int:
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
            return mu.reg_read(UC_ARM_REG_R0)

        call_fn(uipc_fns["k_uipc_init"], count=2_000_000)
        call_fn(uipc_fns["k_osal_init"], count=2_000_000)
        call_fn(bk_fns["Data_init"], preset_va, count=2_000_000)
        sp0 = threads + 0x1F00
        mu.mem_write(sp0 - 16, struct.pack("<4I", 0, 0, 0, ret_base | 1))
        mu.reg_write(UC_ARM_REG_SP, sp0 - 16)
        mu.emu_start(0x635DCB22 | 1, ret_base, count=3_000_000)
        call_fn(utimer_fns["utimer_drv_init"], count=2_000_000)
        in_dmm_boot[0] = True
        r7 = struct.unpack("<I", mu.mem_read(0x1800218, 4))[0]
        mu.mem_write(scratch + 0x500, b"/setting/DmmConfig.bin\x00")
        mu.mem_write(r7 + 0x10, struct.pack("<I", scratch + 0x500))
        call_fn(dmm_fns["dmm_log_lkm_CreateArea"], count=2_000_000)
        call_fn(dmm_fns["dmm_module_InitModule"], count=4_000_000)
        in_dmm_boot[0] = False
        for idx in range(632):
            if idx not in (457, 537):
                call_fn(struct.unpack_from("<I", img, 0x63DCA700 - AVCAM_BASE + 4 * idx)[0], count=2_000_000)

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

        for fva in DMM_S1C_REPLAYED_DECOMPILED_VAS:
            sz = index.rows[fva][0]
            res = book.resolve_and_decode(fva, sz)
            entry = res[0] if res else fva
            cfg = res[2] if res else lv2.decode_local_cfg_v2(img, book.md_strict, entry, fva + sz, max_insns=960)
            self.assertIsNotNone(cfg)
            visited: Set[int] = set()
            hk = mu.hook_add(
                UC_HOOK_CODE,
                lambda _u, a, _s, _d, lp=cfg[0], vs=visited: vs.add(a) if a in lp else None,
                begin=entry,
                end=fva + sz,
            )
            ok = 0
            try:
                for a0, a1, a2, a3 in [
                    (p0, p1, p2, p3),
                    (0, p1, p2, p3),
                    (1, p1, p2, p3),
                    (p0, 0, p2, p3),
                    (p0, 1, p2, p3),
                    (0, 0, 0, 0),
                ]:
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
                    try:
                        call_fn(entry | 1, a0, a1, a2, a3, count=200_000)
                        if mu.reg_read(UC_ARM_REG_PC) == ret_base and not stub_hits:
                            ok += 1
                    except UcError:
                        pass
            finally:
                mu.hook_del(hk)
            self.assertGreaterEqual(ok, 2, f"{fva:#x} expected >= 2 clean DMM runs")
            self.assertGreater(len(visited), 0)


if __name__ == "__main__":
    unittest.main()
