"""Verification tests for E5017: Shard 9R Slot-3 VA-band backup.ko dual-state NVRAM, 3-level all-byte-nonzero object graph, and direct IFD stream upgrades (57 contracts)."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import struct
import unittest
from unittest import mock

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_INTR, UC_HOOK_MEM_WRITE, UC_MODE_THUMB, UC_PROT_ALL, Uc, UcError
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_SP

from tests.test_avcam_s9r_s3_band_v15_exif_ifd_upgrades import (
    AVCAM_NEG1_BX,
    AVCAM_SHA256,
    BASE,
    P_NZ_OBJ,
    SLOT3_BAND_MAX,
    SLOT3_BAND_MIN,
    _find_tar_and_db,
)
from tests.test_avcam_s9r_s3_band_v18_dmm_concolic_upgrades import (
    _ReplayHarnessE5016,
    _decode_local_cfg_v18,
)
from tools.research import avcam_dashboard as dashboard
from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v3_specs as lv3
from tools.research import avcam_linked_v6_specs as lv6
from tools.research import avcam_linked_v9_specs as lv9
from tools.research import avcam_s9r_tag_v3_specs as tv3

REPO_ROOT = Path(__file__).resolve().parent.parent
MAP_DIR = REPO_ROOT / "docs" / "avcam-map"
UP4_LEDGER = MAP_DIR / "s3-band-upgrades-4.jsonl"
EVIDENCE_PATH = REPO_ROOT / "docs" / "evidence" / "5017-avcam-9r-s3-band-v20-bkup-nzgraph-upgrades.md"

BKUP_BANK_COUNT_VA = 0x00680010
P_NZ_LVL2 = 0x20351104

# Verbatim 24-byte guard/ID helper at 0x63d6a930..0x63d6a948 from av-cam.bin (90d515cf...):
#   0x63d6a930: ldrb r3, [r0, #4]
#   0x63d6a932: cbz  r3, #0x63d6a942  -> movs r0, #2; bx lr
#   0x63d6a934: ldr  r3, [r0]
#   0x63d6a936: cmp  r1, r3 / bne #0x63d6a944 -> movs r0, #4; bx lr (or tail-call at 0x63d6a93c)
VERBATIM_GUARD_HELPER_0X63D6A930_HEX = "037933b10368994205d10c30114600f072b8022070470420"


class _ReplayHarnessE5017(_ReplayHarnessE5016):
    """Cold verification VM supporting V19 (backup.ko dual-state + NVRAM + uipc_opt) and V20 (3-level all-byte-nonzero object graph + direct IFD)."""

    def __init__(self, tar_root: Path) -> None:
        self._dirty_low: set[int] = set()
        self.pnz_lvl2_bytes = struct.pack("<I", 0x01010101) * (0x10000 // 4)
        self.obj_nz_4k = struct.pack("<I", P_NZ_OBJ) * (0x4000 // 4)
        super().__init__(tar_root)

        self.mu.hook_add(
            UC_HOOK_INTR,
            lambda u, intno, _d: u.reg_write(UC_ARM_REG_R0, 0) if intno == 2 else None,
        )

        # Bake uipc_opt + 4 = 0x2000 on top of V18 snapshot (which holds k_osal_init @ 0x380000 + 0x910042)
        self.mod_snap_s1 = self.v18_mod_s1
        self.low_ram_snap_s1 = self.v18_low_s1
        self.km_boot_s1 = self.v18_km_s1
        self.set_uipc_mode(True)
        if "uipc_opt" in self.uipc_fns:
            self.mu.mem_write(self.uipc_fns["uipc_opt"] + 4, struct.pack("<I", 0x2000))
        self.v19_mod_s1 = bytes(self.mu.mem_read(0x00100000, len(self.v18_mod_s1)))
        self.v19_low_s1 = self.v18_low_s1
        self.v19_km_s1 = self.v18_km_s1
        self.set_uipc_mode(False)

        # Save V19 pnz_bytes (0x01010101) and build V20 pnz_bytes (0x20351104 -> 0x01010101)
        self.v19_pnz_bytes = self.pnz_bytes
        pnz1 = bytearray(struct.pack("<I", P_NZ_LVL2) * (0x10000 // 4))
        struct.pack_into("<I", pnz1, P_NZ_OBJ - 0x20340000, lv9.VT_ITA_RET0)
        self.v20_pnz_bytes = bytes(pnz1)

        def _on_low_w(_u, _a, addr: int, sz: int, _v: int, _d: object) -> None:
            lo = addr & ~0xFFF
            hi = ((addr + max(sz, 1) - 1) & ~0xFFF) + 0x1000
            for pg in range(lo, hi, 0x1000):
                if 0x00680000 <= pg < 0x00890000:
                    self._dirty_low.add(pg)

        def _on_nz2_w(_u, _a, addr: int, sz: int, _v: int, _d: object) -> None:
            lo = addr & ~0xFFF
            hi = ((addr + max(sz, 1) - 1) & ~0xFFF) + 0x1000
            for pg in range(lo, hi, 0x1000):
                self.dirty_pages.add(pg)

        self.mu.hook_add(UC_HOOK_MEM_WRITE, _on_low_w, begin=0x00680000, end=0x0088FFFF)
        self.mu.hook_add(UC_HOOK_MEM_WRITE, _on_nz2_w, begin=0x20350000, end=0x2036FFFF)
        self.dirty_pages.clear()
        self.dirty_rw.clear()
        self._dirty_low.clear()

    def restore_guest_dirty_fast(self) -> None:
        super().restore_guest_dirty_fast()
        for pg in self._dirty_low:
            off = pg - 0x00200000
            if 0 <= off <= len(self.low_ram_snap) - 0x1000:
                self.mu.mem_write(pg, self.low_ram_snap[off : off + 0x1000])
        self._dirty_low.clear()

    def _run_v8(
        self,
        entry_va,
        poly_vt,
        regs,
        leaf_buf,
        pbss,
        trace_on,
        zero_bss,
        bpatches,
        tpcs,
        zero_structs: bool = False,
        step_cap: int = 35_000,
    ):
        if zero_structs and poly_vt is not None and self.zero_struct_blob is self.obj_nz_4k:
            bpatches = [
                (self.p0, 4, poly_vt),
                (self.p1, 4, poly_vt),
                (self.p2, 4, poly_vt),
                (self.p3, 4, poly_vt),
                (P_NZ_OBJ, 4, poly_vt),
                (P_NZ_LVL2, 4, poly_vt),
                *bpatches,
            ]
        return super()._run_v8(
            entry_va, poly_vt, regs, leaf_buf, pbss, trace_on, zero_bss, bpatches, tpcs, zero_structs=zero_structs, step_cap=step_cap
        )

    def run_spec_e5017(self, entry_va: int, spec: dict, tpcs: list[int], is_v20: bool) -> int | None:
        self.mod_snap_s1 = self.v19_mod_s1
        self.low_ram_snap_s1 = self.v19_low_s1
        self.km_boot_s1 = self.v19_km_s1
        self.pnz_bytes = self.v20_pnz_bytes if is_v20 else self.v19_pnz_bytes

        uipc = bool(spec["uipc"])
        q_ids = spec["q_ids"]
        sem_ids = spec.get("sem_ids", [])
        eff_qcb = spec["q_cb"]
        self.set_uipc_mode(uipc)
        self._install_static_arenas(use_static_ifd=True)
        if is_v20:
            self.mu.mem_write(0x20350000, self.pnz_lvl2_bytes)
            for pgo in range(0, 0x10000, 0x1000):
                self.tracked_boot_pages[0x20350000 + pgo] = self.pnz_lvl2_bytes[pgo : pgo + 0x1000]
        self.mu.mem_write(0x0090EF38, self.dmm_ring_hdr)
        self.dirty_pages.clear()
        self.dirty_rw.clear()
        self._dirty_low.clear()

        if uipc and (q_ids or sem_ids) and eff_qcb:
            cb = (
                self.avcam_ret1_cb if eff_qcb == "ret1"
                else AVCAM_NEG1_BX if eff_qcb == "neg1"
                else self.avcam_ret0_cb
            )
            ret_flag = 0 if eff_qcb == "ret0" else (2 if eff_qcb == "neg1" else 1)
            for idx_q, q in enumerate(q_ids[:12]):
                try:
                    self._call_arm(self.uipc_fns["osal_reg_msg_queue_cb"], q, cb, 0, 0)
                except UcError:
                    pass
                try:
                    self._call_arm(self.uipc_fns["osal_reg_sync_msg_queue_cb"], q, self.priv + 0x74000 + 8 * idx_q, cb, ret_flag)
                except UcError:
                    pass
                try:
                    self._call_arm(self.uipc_fns["osal_sig_sem"], q)
                except UcError:
                    pass
            for q in q_ids[:8]:
                for _ in range(4):
                    try:
                        self._call_arm(self.uipc_fns["osal_sig_sem"], q)
                    except UcError:
                        break
            for sid in sem_ids[:8]:
                for _ in range(6):
                    try:
                        self._call_arm(self.uipc_fns["osal_sig_sem"], sid)
                    except UcError:
                        break

        lf_kind = spec["lf"]
        lf = (
            self.one_low4 if lf_kind == "one"
            else self.u16_ones_low4 if lf_kind == "u16"
            else self.bytes1_low4 if lf_kind == "b1"
            else self.ptr_low4 if lf_kind == "ptr"
            else self.zero_low4
        )
        extra_bp = [(a, rsz, v) for a, rsz, v in spec["bp"]]
        if spec.get("bkup_off", False):
            extra_bp.append((BKUP_BANK_COUNT_VA, 4, 0))
        pbss_mode = spec["pbss"]
        use_v8_pbss = pbss_mode == "p3"
        if pbss_mode == "pnz":
            for ba in spec["zb"]:
                extra_bp.append((ba, 4, P_NZ_OBJ))
        elif pbss_mode == "ones":
            for ba in spec["zb"]:
                extra_bp.append((ba, 4, 0x01010101))

        if spec.get("nz_objs", False):
            orig_zblob = self.zero_struct_blob
            self.zero_struct_blob = self.obj_nz_4k
            try:
                return self._run_v9(
                    entry_va,
                    spec["vt"],
                    tuple(spec["regs"]),
                    lf,
                    use_v8_pbss,
                    bool(spec["trc"]),
                    list(spec["zb"]) if use_v8_pbss else [],
                    extra_bp,
                    tpcs,
                    zero_structs=True,
                    ops_mode=int(spec.get("ops", 0)),
                    ios_mode=bool(spec.get("ios", False)),
                    pool_on=bool(spec.get("pl", False)),
                    step_cap=24_000,
                )
            finally:
                self.zero_struct_blob = orig_zblob

        return self._run_v9(
            entry_va,
            spec["vt"],
            tuple(spec["regs"]),
            lf,
            use_v8_pbss,
            bool(spec["trc"]),
            list(spec["zb"]) if use_v8_pbss else [],
            extra_bp,
            tpcs,
            zero_structs=bool(spec["zs"]),
            ops_mode=int(spec.get("ops", 0)),
            ios_mode=bool(spec.get("ios", False)),
            pool_on=bool(spec.get("pl", False)),
            step_cap=24_000,
        )


class OfflineS9RS3BandV20BkupNzGraphTests(unittest.TestCase):
    """Offline CI checks for s3-band-upgrades-4.jsonl and verbatim 0x63d6a930 byte/word object guard."""

    def test_ledger_is_sorted_disjoint_and_shard_synced(self) -> None:
        self.assertTrue(UP4_LEDGER.is_file())
        self.assertTrue(EVIDENCE_PATH.is_file())

        shards = dashboard.load_shards(MAP_DIR)
        dashboard.validate(shards, dashboard.load_denominators(MAP_DIR))
        fn = shards["9R"]["functions"]
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], fn["total"])
        self.assertTrue(any("E5017" in n for n in shards["9R"]["notes"]))

        up4_rows = leaf_specs.read_ledger(UP4_LEDGER)
        self.assertEqual(len(up4_rows), 57)

        up4_vas = [int(r["va"], 16) for r in up4_rows]
        self.assertEqual(up4_vas, sorted(set(up4_vas)))
        self.assertTrue(all(SLOT3_BAND_MIN <= v < SLOT3_BAND_MAX for v in up4_vas))

        prior_dec_vas: set[int] = set()
        for p in sorted(MAP_DIR.glob("*functions*.jsonl")):
            for rec in leaf_specs.read_ledger(p):
                st = rec.get("state") or ("DECOMPILED" if "decompiled" in p.name else "SPEC_READY")
                if st == "DECOMPILED":
                    prior_dec_vas.add(int(rec["va"], 16))
        self.assertTrue(set(up4_vas).issubset(prior_dec_vas))

        other_up_vas: set[int] = set()
        for p in sorted(MAP_DIR.glob("*upgrades*.jsonl")):
            if p.name == UP4_LEDGER.name:
                continue
            for rec in leaf_specs.read_ledger(p):
                other_up_vas.add(int(rec["va"], 16))
        self.assertEqual(set(up4_vas) & other_up_vas, set())

    def test_verbatim_guard_0x63d6a930_zero_low_byte_vs_all_byte_nonzero_in_unicorn(self) -> None:
        blob = bytes.fromhex(VERBATIM_GUARD_HELPER_0X63D6A930_HEX)
        self.assertEqual(len(blob), 24)
        insns = list(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(blob, 0x63D6A930))
        self.assertEqual(insns[0].mnemonic, "ldrb")
        self.assertEqual(insns[1].mnemonic, "cbz")

        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        for pg in (0x20010000, 0x63D6A000, 0x71000000):
            mu.mem_map(pg, 0x2000, UC_PROT_ALL)
        mu.mem_write(0x63D6A930, blob)
        # Tail target 0x63d6aa26 (b.w from 0x63d6a93e): movs r0, #0; bx lr
        mu.mem_write(0x63D6AA26, bytes.fromhex("00207047"))
        # Append bx lr after movs r0, #4 at 0x63d6a946 so all 3 exit arms return cleanly
        mu.mem_write(0x63D6A948, bytes.fromhex("7047"))

        # Case 1: Legacy 0x20050000 pointer fill has low byte 0x00 at [r0 + 4] -> cbz traps at r0 == 2
        mu.mem_write(0x20010000, struct.pack("<2I", 0x20050000, 0x20050000))
        mu.reg_write(UC_ARM_REG_SP, 0x71001F00)
        mu.reg_write(UC_ARM_REG_LR, 0x63D6AB00 | 1)
        mu.reg_write(UC_ARM_REG_R0, 0x20010000)
        mu.reg_write(UC_ARM_REG_R1, 0x20050000)
        mu.emu_start(0x63D6A930 | 1, 0x63D6AB00, count=32)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 2)

        # Case 2: All-byte-nonzero P_NZ_OBJ (0x20341104) has [r0 + 4] byte == 0x04 != 0:
        #   mismatching r1 -> returns 4; matching r1 == P_NZ_OBJ -> reaches tail 0x63d6aa24 -> returns 0!
        mu.mem_write(0x20010000, struct.pack("<2I", P_NZ_OBJ, P_NZ_OBJ))
        mu.reg_write(UC_ARM_REG_SP, 0x71001F00)
        mu.reg_write(UC_ARM_REG_LR, 0x63D6AB00 | 1)
        mu.reg_write(UC_ARM_REG_R0, 0x20010000)
        mu.reg_write(UC_ARM_REG_R1, 0x11111111)
        mu.emu_start(0x63D6A930 | 1, 0x63D6AB00, count=32)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 4)

        mu.reg_write(UC_ARM_REG_SP, 0x71001F00)
        mu.reg_write(UC_ARM_REG_LR, 0x63D6AB00 | 1)
        mu.reg_write(UC_ARM_REG_R0, 0x20010000)
        mu.reg_write(UC_ARM_REG_R1, P_NZ_OBJ)
        mu.emu_start(0x63D6A930 | 1, 0x63D6AB00, count=32)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)

    def test_live_suite_skips_cleanly_without_firmware(self) -> None:
        with mock.patch.dict(os.environ, {"AVCAM_BIN": "__missing__"}):
            self.assertIsNone(_find_tar_and_db())
            with self.assertRaises(unittest.SkipTest):
                LiveS9RS3BandV20BkupNzGraphTests.setUpClass()


class LiveS9RS3BandV20BkupNzGraphTests(unittest.TestCase):
    """Live cold re-verification of all 57 SPEC_READY E5017 contracts."""

    harness: _ReplayHarnessE5017 | None = None
    index: leaf_specs.Index | None = None
    book: lv3.WitnessBookV3 | None = None

    @classmethod
    def setUpClass(cls) -> None:
        found = _find_tar_and_db()
        if found is None:
            raise unittest.SkipTest("Local ILCE-6400 firmware or avcam_map.sqlite not present")
        tar_root, db_path = found
        cls.harness = _ReplayHarnessE5017(tar_root)
        cls.index = leaf_specs.Index(db_path)
        cls.book = lv3.WitnessBookV3(cls.harness.img, cls.index, db_path, REPO_ROOT)

    def test_re_verify_all_57_spec_ready_e5017_contracts(self) -> None:
        assert self.harness is not None and self.index is not None and self.book is not None
        h = self.harness
        self.assertEqual(hashlib.sha256(h.img).hexdigest(), AVCAM_SHA256)

        up4_rows = leaf_specs.read_ledger(UP4_LEDGER)
        self.assertEqual(len(up4_rows), 57)

        for row in up4_rows:
            va = int(row["va"], 16)
            sz, _reg, orig = self.index.rows[va]
            raw = h.img[va - BASE : va - BASE + sz]
            self.assertEqual(hashlib.sha256(raw).hexdigest(), row["body_sha256"], row["va"])

            entry_va = int(row.get("entry_va", row["va"]), 16)
            decode_end_va = int(row["decode_end_va"], 16)
            res = lv6.resolve_and_decode_v6(self.book, va, sz, orig)
            if res is not None and res[2] is not None and decode_end_va == va + sz:
                local_pcs, req_raw, *_ = res[2]
            else:
                cfg_ext = _decode_local_cfg_v18(h.img, self.book.md_strict, entry_va, decode_end_va, max_insns=2048)
                self.assertIsNotNone(cfg_ext, row["va"])
                assert cfg_ext is not None
                local_pcs, req_raw, *_ = cfg_ext

            dead = tv3.find_unsatisfiable_partition_edges(h.img, self.book.md_strict, local_pcs, req_raw)
            req_set = {e for e in req_raw if e not in dead}
            min_pc = min(entry_va, min(local_pcs))
            end_bound = max(decode_end_va, max(local_pcs) + 4)
            is_v20 = "s3_band_v20_nzgraph_cbslots" in row["roles"]

            h.pnz_bytes = h.v20_pnz_bytes if is_v20 else h.v19_pnz_bytes
            h.reset_for_fn_mode(use_static_ifd=True)
            v_tpcs: list[int] = []
            vhk = h.mu.hook_add(
                UC_HOOK_CODE,
                lambda _u, a, _s, _d, lp=local_pcs: v_tpcs.append(a) if a in lp else None,
                begin=min_pc,
                end=end_bound,
            )
            vis: set[int] = set()
            edg: set[tuple[int, int]] = set()
            rets: list[str] = []
            try:
                for sp in row["winning_specs"]:
                    rv = h.run_spec_e5017(entry_va, sp, v_tpcs, is_v20=is_v20)
                    self.assertIsNotNone(rv, f"Failed spec on {row['va']}")
                    assert rv is not None
                    rets.append(f"0x{rv:08x}")
                    vis.update(v_tpcs)
                    edg.update(set(zip(v_tpcs, v_tpcs[1:])) & req_set)
            finally:
                h.mu.hook_del(vhk)

            self.assertEqual(vis, local_pcs, f"Incomplete insns on {row['va']}")
            self.assertTrue(req_set.issubset(edg), f"Missing edges on {row['va']}")
            self.assertEqual(rets, row["sample_returns"], f"Return mismatch on {row['va']}")


if __name__ == "__main__":
    unittest.main()
