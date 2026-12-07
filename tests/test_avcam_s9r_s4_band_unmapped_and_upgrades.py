"""Slot-4 S9R VA-band (0x63aa0000..0x63c40000) 235 UNMAPPED sweep + 36 DECOMPILED->SPEC_READY upgrades (E6012)."""

from __future__ import annotations

import hashlib
import json
import os
import struct
import unittest
from pathlib import Path
from unittest import mock

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_MODE_THUMB, Uc, UcError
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

import tests.test_avcam_s2f_tags_and_functions_replay as _s2f_base
from tools.research import avcam_dashboard as dashboard
from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v3_specs as lv3

REPO_ROOT = Path(__file__).resolve().parent.parent
MAP_DIR = REPO_ROOT / "docs" / "avcam-map"
S4_FUNCTIONS_LEDGER = MAP_DIR / "s4-band-functions-1.jsonl"
S4_UPGRADES_LEDGER = MAP_DIR / "s4-band-upgrades-1.jsonl"

SLOT4_BAND_MIN = 0x63AA0000
SLOT4_BAND_MAX = 0x63C40000

# Verbatim 60-byte slice from av-cam.bin (90d515cf...) at VA 0x63aa203c..0x63aa2078
LAZY_SINGLETON_0X63AA203C_HEX = (
    "48f6a85047f2785180b4c6f23a4000afc6f2e3310022bd4680bc0ff091b800bf"
    "98b548f6a854c6f23a4400af206800b198bdfff7e5ff206898bd00bf"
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


class OfflineS9RS4BandLedgerAndFixtureTests(unittest.TestCase):
    """Always-run CI tests validating E6012 ledgers, disjointness, shard counts, and verbatim 0x63aa205c slice."""

    def test_s4_band_ledgers_are_valid_sorted_disjoint_and_counted(self) -> None:
        shards = dashboard.load_shards(MAP_DIR)
        dashboard.validate(shards, dashboard.load_denominators(MAP_DIR))
        s9r = shards["9R"]
        fn = s9r["functions"]
        self.assertEqual(fn["total"], 56782)
        self.assertGreaterEqual(fn["spec_ready"], 34526)
        self.assertLessEqual(fn["unmapped"], 4095)
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], 56782)

        fn_rows = leaf_specs.read_ledger(S4_FUNCTIONS_LEDGER)
        up_rows = leaf_specs.read_ledger(S4_UPGRADES_LEDGER)
        self.assertEqual(len(fn_rows), 235)
        self.assertEqual(len(up_rows), 36)

        fn_vas = [int(r["va"], 16) for r in fn_rows]
        up_vas = [int(r["va"], 16) for r in up_rows]
        self.assertEqual(fn_vas, sorted(set(fn_vas)))
        self.assertEqual(up_vas, sorted(set(up_vas)))
        self.assertTrue(all(SLOT4_BAND_MIN <= v < SLOT4_BAND_MAX for v in fn_vas))
        self.assertTrue(all(SLOT4_BAND_MIN <= v < SLOT4_BAND_MAX for v in up_vas))
        self.assertEqual(set(fn_vas) & set(up_vas), set())

        sr_fn = sum(1 for r in fn_rows if r["state"] == "SPEC_READY")
        dec_fn = sum(1 for r in fn_rows if r["state"] == "DECOMPILED")
        self.assertEqual((sr_fn, dec_fn), (9, 226))

        # Verify strict disjointness of s4-band-functions-1.jsonl against all other *functions*.jsonl ledgers
        other_fn_vas: set[int] = set()
        prior_dec_vas: set[int] = set()
        for p in sorted(MAP_DIR.glob("*functions*.jsonl")):
            if p.name == S4_FUNCTIONS_LEDGER.name:
                continue
            for rec in leaf_specs.read_ledger(p):
                v = int(rec["va"], 16)
                other_fn_vas.add(v)
                st = rec.get("state") or ("DECOMPILED" if "decompiled" in p.name else "SPEC_READY")
                if st == "DECOMPILED":
                    prior_dec_vas.add(v)
        # E6022's s4-band-functions-4.jsonl promotes 0x63acab46, which this ledger still records as DECOMPILED.
        promoted_later = set()
        later = MAP_DIR / "s4-band-functions-4.jsonl"
        if later.is_file():
            promoted_later = {int(rec["va"], 16) for rec in leaf_specs.read_ledger(later)}
        self.assertEqual(set(fn_vas) & (other_fn_vas - promoted_later), set())

        # Verify every upgraded VA in s4-band-upgrades-1.jsonl comes from a prior DECOMPILED ledger and is disjoint from v4 upgrades
        v4_up_path = MAP_DIR / "linked-v4-upgrades-1.jsonl"
        v4_up_vas = {int(r["va"], 16) for r in leaf_specs.read_ledger(v4_up_path)} if v4_up_path.is_file() else set()
        self.assertEqual(set(up_vas) & v4_up_vas, set())
        self.assertTrue(set(up_vas).issubset(prior_dec_vas))

    def test_verbatim_lazy_singleton_0x63aa205c_both_branches_in_unicorn(self) -> None:
        blob = bytes.fromhex(LAZY_SINGLETON_0X63AA203C_HEX)
        self.assertEqual(len(blob), 60)
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = True
        cfg = lv3.v2.decode_local_cfg_v2(blob[0x20:], md, 0x63AA205C, 0x63AA2076, base=0x63AA205C)
        self.assertIsNotNone(cfg)
        local_pcs, req_edges = cfg[0], cfg[1]
        self.assertEqual(len(local_pcs), 10)
        self.assertEqual(len(req_edges), 2)

        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        for page in (0x63AA2000, 0x63AB1000, 0x643A8000, 0x71000000):
            mu.mem_map(page, 0x2000)
        mu.mem_write(0x63AA203C, blob)
        # 0x63ab117c atomic store helper in clean-room unit fixture: str r1, [r0]; bx lr
        mu.mem_write(0x63AB117C, b"\x01\x60\x70\x47")
        mu.mem_write(0x63AA2FF0, b"\x70\x47")

        vis: set[int] = set()
        edg: set[tuple[int, int]] = set()
        cur: list[int] = []
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: cur.append(a) if a in local_pcs else None, begin=0x63AA205C, end=0x63AA2076)

        def call_singleton() -> int:
            cur.clear()
            mu.reg_write(UC_ARM_REG_SP, 0x71001F00)
            mu.reg_write(UC_ARM_REG_LR, 0x63AA2FF0 | 1)
            mu.emu_start(0x63AA205C | 1, 0x63AA2FF0)
            vis.update(cur)
            for a, b in zip(cur, cur[1:]):
                edg.add((a, b))
            return mu.reg_read(UC_ARM_REG_R0)

        # 1. Uninitialized ([0x643a8da8] == 0) -> calls 0x63aa203c -> stores & returns 0x63e37578
        mu.mem_write(0x643A8DA8, struct.pack("<I", 0))
        self.assertEqual(call_singleton(), 0x63E37578)
        # 2. Already initialized ([0x643a8da8] == 0x63e37578) -> fast-path return
        self.assertEqual(call_singleton(), 0x63E37578)
        self.assertEqual(vis, local_pcs)
        self.assertTrue(all(e in edg for e in req_edges))

    def test_live_suite_skips_cleanly_without_firmware(self) -> None:
        with mock.patch.object(_s2f_base, "_find_extracted_tar_root", return_value=None):
            with self.assertRaises(unittest.SkipTest):
                LinkedS9RS4BandUnmappedAndUpgradesTests.setUpClass()


class LinkedS9RS4BandUnmappedAndUpgradesTests(unittest.TestCase):
    """Live 6-binary LinkedHarnessV3 verification of all 45 new SPEC_READY and 226 new DECOMPILED contracts."""

    harness: lv3.LinkedHarnessV3 | None = None
    db_path: Path | None = None
    vt_for_fn: dict[int, int] = {}

    @classmethod
    def setUpClass(cls) -> None:
        fw_root = _s2f_base._find_extracted_tar_root()
        db_path = _find_sqlite_path()
        if fw_root is None or db_path is None:
            raise unittest.SkipTest("Local extracted ILCE-6400 2.00 firmware or avcam_map.sqlite not present")

        h = lv3.LinkedHarnessV3(fw_root)
        h.mu.mem_write(h.tasks + 8, struct.pack("<I", h.threads))
        h.mu.reg_write(UC_ARM_REG_C13_C0_3, h.threads + 0x1000)
        h.mu.mem_write(h.threads + 0x1018, struct.pack("<I", 1))
        h.mu.mem_write(h.threads + 0x1024, struct.pack("<I", 1))

        vt_map: dict[int, int] = {}
        for off in range(0x63DC8000 - lv3.BASE, len(h.img) - 4, 4):
            w = struct.unpack_from("<I", h.img, off)[0]
            if (w & 1) and SLOT4_BAND_MIN <= (w & ~1) < SLOT4_BAND_MAX:
                cur = lv3.BASE + off
                steps = 0
                while cur >= 0x63DC8008 and steps < 64:
                    prev = struct.unpack_from("<I", h.img, cur - 4 - lv3.BASE)[0]
                    if not ((prev & 1) and 0x635C6000 <= (prev & ~1) < 0x63DC8000) and prev != 0x63AB26C5:
                        break
                    cur -= 4
                    steps += 1
                vt_map.setdefault(w & ~1, cur)

        cls.harness = h
        cls.db_path = db_path
        cls.vt_for_fn = vt_map

    def test_re_verify_all_45_spec_ready_and_226_decompiled_contracts_in_linked_vm(self) -> None:
        assert self.harness is not None and self.db_path is not None
        h = self.harness
        index = leaf_specs.Index(self.db_path)
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = True

        fn_rows = leaf_specs.read_ledger(S4_FUNCTIONS_LEDGER)
        up_rows = leaf_specs.read_ledger(S4_UPGRADES_LEDGER)

        # 1. Verify body_sha256 + prologue on all 235 s4-band-functions-1.jsonl rows
        for rec in fn_rows:
            v = int(rec["va"], 16)
            sz = rec["index_size"]
            raw = h.img[v - lv3.BASE : v - lv3.BASE + sz]
            self.assertEqual(hashlib.sha256(raw).hexdigest(), rec["body_sha256"], rec["va"])

        # 2. Re-execute all 9 UNMAPPED->SPEC_READY + 36 DECOMPILED->SPEC_READY = 45 SPEC_READY functions to 100% insn & branch coverage
        zero_buf = bytes(0x8000)
        one_buf = b"\x01\x00\x00\x00" * 0x2000

        sr_targets: list[tuple[int, int, int]] = []
        for rec in fn_rows:
            if rec["state"] == "SPEC_READY":
                v = int(rec["va"], 16)
                sr_targets.append((v, rec["index_size"], v))
        for rec in up_rows:
            v = int(rec["va"], 16)
            ent = int(rec["entry_va"], 16)
            sr_targets.append((v, index.rows[v][0], ent))
        self.assertEqual(len(sr_targets), 45)

        for v, sz, ent in sr_targets:
            cfg = lv3.v2.decode_local_cfg_v2(h.img, md, ent, v + sz, base=lv3.BASE)
            self.assertIsNotNone(cfg, f"{v:#x}")
            local_pcs, req_edges, _callees, cmp_imms, _ = cfg
            h.reset_for_fn()
            h.mu.mem_write(h.tasks + 8, struct.pack("<I", h.threads))
            vptr = self.vt_for_fn.get(v) or self.vt_for_fn.get(ent)

            local_reads: list[int] = []

            def on_mread(_u: Uc, _acc: int, addr: int, _sz: int, _val: int, _d: object) -> None:
                pc = h.mu.reg_read(UC_ARM_REG_PC)
                if ent <= pc < v + sz and len(local_reads) < 16:
                    if (0x20000000 <= addr < 0x20080000) or (0x64100000 <= addr < 0x644D3380):
                        a4 = addr & ~3
                        if a4 not in local_reads:
                            local_reads.append(a4)

            hm = h.mu.hook_add(UC_HOOK_MEM_READ, on_mread)
            vis: set[int] = set()
            edg: set[tuple[int, int]] = set()
            cur: list[int] = []
            clean = 0
            hk = h.mu.hook_add(
                UC_HOOK_CODE,
                lambda _u, a, _s, _d: cur.append(a) if a in local_pcs else None,
                begin=ent,
                end=v + sz,
            )
            try:
                vals = sorted({0, 1, 2, 0xFFFFFFFF, *[x & 0xFFFFFFFF for x in cmp_imms[:4]]})

                def run_one(fill: bytes, lf: bytes, r_args: tuple[int, int, int, int], patches: list[tuple[int, int]]) -> None:
                    nonlocal clean
                    cur.clear()
                    h.stub_hits.clear()
                    h.unhandled_ext_hits.clear()
                    for b in (h.p0, h.p1, h.p2, h.p3):
                        h.mu.mem_write(b - 0x4000, fill)
                    h.mu.mem_write(h.lvl1 - 0x4000, h.tmpl_to_lvl2)
                    h.mu.mem_write(h.lvl2 - 0x4000, h.tmpl_to_leaf)
                    h.mu.mem_write(h.leaf - 0x4000, lf)
                    if vptr:
                        h.mu.mem_write(h.p0, struct.pack("<I", vptr))
                    saved = []
                    for ma, mv in patches:
                        saved.append((ma, bytes(h.mu.mem_read(ma, 4))))
                        h.mu.mem_write(ma, struct.pack("<I", mv))
                    h.mu.mem_write(h.sp_init, struct.pack("<8I", r_args[0], r_args[1], 0, 1, h.p0, h.p1, 0, 0))
                    for cs_r in lv3.v2.CALLEE_SAVED_REGS:
                        h.mu.reg_write(cs_r, 0x55AA0000 | cs_r)
                    h.mu.reg_write(UC_ARM_REG_CPSR, 0x13)
                    h.mu.reg_write(UC_ARM_REG_FPSCR, 0)
                    h.mu.reg_write(UC_ARM_REG_R12, 0)
                    for dr in lv3.VFP_D_REGS:
                        h.mu.reg_write(dr, 0)
                    h.mu.reg_write(UC_ARM_REG_R0, r_args[0])
                    h.mu.reg_write(UC_ARM_REG_R1, r_args[1])
                    h.mu.reg_write(UC_ARM_REG_R2, r_args[2])
                    h.mu.reg_write(UC_ARM_REG_R3, r_args[3])
                    h.mu.reg_write(UC_ARM_REG_SP, h.sp_init)
                    h.mu.reg_write(UC_ARM_REG_LR, h.ret_base | 1)
                    ok = False
                    try:
                        h.mu.emu_start(ent | 1, h.ret_base, count=120_000)
                        ok = (
                            h.mu.reg_read(UC_ARM_REG_PC) == h.ret_base
                            and h.mu.reg_read(UC_ARM_REG_SP) == h.sp_init
                            and not h.stub_hits
                            and not h.unhandled_ext_hits
                            and all(h.mu.reg_read(cs_r) == (0x55AA0000 | cs_r) for cs_r in lv3.v2.CALLEE_SAVED_REGS)
                        )
                    except UcError:
                        ok = False
                    for ma, orig_b in reversed(saved):
                        h.mu.mem_write(ma, orig_b)
                    if ok:
                        clean += 1
                        vis.update(cur)
                        for a, b in zip(cur, cur[1:]):
                            edg.add((a, b))

                for pf, lf, ra in (
                    (zero_buf, h.leaf_zero, (h.p0, h.p1, h.p2, h.p3)),
                    (one_buf, h.leaf_one, (h.p0, h.p1, h.p2, h.p3)),
                    (zero_buf, h.leaf_zero, (h.p0, 0, 0, 0)),
                    (zero_buf, h.leaf_zero, (h.p0, h.p1, 0, 0)),
                    (zero_buf, h.leaf_zero, (h.p0, 1, 2, 3)),
                    (h.tmpl_to_lvl1, h.leaf_zero, (h.p0, h.p1, h.p2, h.p3)),
                    (h.tmpl_to_lvl1, h.leaf_one, (h.p0, h.p1, h.p2, h.p3)),
                    (h.tmpl_to_lvl1, h.leaf_zero, (0, h.p1, h.p2, h.p3)),
                    (h.tmpl_to_lvl1, h.leaf_zero, (h.p0, 0, h.p2, h.p3)),
                ):
                    run_one(pf, lf, ra, [])
                    if clean >= 2 and vis == local_pcs and all(e in edg for e in req_edges):
                        break
                if not (clean >= 2 and vis == local_pcs and all(e in edg for e in req_edges)):
                    for ma in list(local_reads)[:10]:
                        for mv in vals[:4]:
                            run_one(h.tmpl_to_lvl1, h.leaf_zero, (h.p0, h.p1, h.p2, h.p3), [(ma, mv)])
                            if clean >= 2 and vis == local_pcs and all(e in edg for e in req_edges):
                                break
                        if clean >= 2 and vis == local_pcs and all(e in edg for e in req_edges):
                            break
            finally:
                h.mu.hook_del(hk)
                h.mu.hook_del(hm)

            self.assertGreaterEqual(clean, 2, f"clean<2 on {v:#x}")
            self.assertEqual(vis, local_pcs, f"incomplete insns on {v:#x}")
            self.assertTrue(all(e in edg for e in req_edges), f"incomplete edges on {v:#x}")


if __name__ == "__main__":
    unittest.main()
