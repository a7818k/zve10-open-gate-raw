"""Verification tests for E6022: Shard 9R Slot-4 VA-band v13 std::locale::_S_initialize_once, .data/.bss rollback & NEG1 RTTI replay."""
from __future__ import annotations

from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import struct
import unittest

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UcError

from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v3_specs as lv3
from tools.research import avcam_linked_v6_specs as lv6
from tools.research import avcam_linked_v8_specs as lv8

REPO_ROOT = Path(__file__).resolve().parents[1]
LEDGER_PATH = REPO_ROOT / "docs/avcam-map/s4-band-functions-4.jsonl"
PRIOR_FN3 = REPO_ROOT / "docs/avcam-map/s4-band-functions-3.jsonl"
SHARD_PATH = REPO_ROOT / "docs/avcam-map/shards/S9R_residue.json"
AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"

CODE_END = lv8.CODE_END
AVCAM_NEG1_BX = 0x6367439F


def _find_tar_and_sqlite() -> tuple[Path | None, Path | None]:
    env_bin = os.environ.get("AVCAM_BIN")
    if env_bin is not None:
        p = Path(env_bin)
        if not p.is_file():
            return None, None
    roots = [REPO_ROOT]
    main_repo = Path(r"C:\Users\scosmiuc\OneDrive - Microsoft\Documents\VSCode Repos\sony-a6400-research")
    if main_repo.exists() and main_repo not in roots:
        roots.append(main_repo)
    tar_root: Path | None = None
    db_path: Path | None = None
    for r in roots:
        cand_tar = r / "firmware/extracted_a6400/firmware.tar_unpacked"
        if tar_root is None and (cand_tar / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").is_file():
            tar_root = cand_tar
        cand_db = r / "artifacts/analysis/avcam-map/avcam_map.sqlite"
        if db_path is None and cand_db.is_file():
            db_path = cand_db
    return tar_root, db_path


class AvcamS9RS4BandLocaleRwRollbackV13Tests(unittest.TestCase):
    """Offline structural + live 9-binary Unicorn verification for E6022 (s4-band-functions-4.jsonl)."""

    def test_ledger_structure_band_disjointness_and_shard_sync(self) -> None:
        self.assertTrue(LEDGER_PATH.is_file(), f"Missing {LEDGER_PATH}")
        rows = [json.loads(line) for line in LEDGER_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(rows), 169)

        trans = Counter((r["from_state"], r["state"]) for r in rows)
        self.assertEqual(trans[("UNMAPPED", "SPEC_READY")], 6)
        self.assertEqual(trans[("UNMAPPED", "DECOMPILED")], 7)
        self.assertEqual(trans[("DECOMPILED", "SPEC_READY")], 156)

        fn3_map = {int(json.loads(ln)["va"], 16): json.loads(ln)["state"] for ln in PRIOR_FN3.read_text(encoding="utf-8").splitlines() if ln.strip()}
        prev_va = -1
        for r in rows:
            va = int(r["va"], 16)
            self.assertGreater(va, prev_va)
            prev_va = va
            self.assertGreaterEqual(va, 0x63AA0000)
            self.assertLess(va, 0x63C40000)
            if r["from_state"] == "UNMAPPED":
                self.assertNotIn(va, fn3_map)
            else:
                self.assertNotEqual(fn3_map.get(va), "SPEC_READY")
            self.assertEqual(r["shard"], "9R")
            if r["state"] == "SPEC_READY":
                self.assertEqual(r["visited_insns"], r["body_insns"])
                self.assertGreaterEqual(len(r["clean_profiles"]), 2)

        shard = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
        fn = shard["functions"]
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], fn["total"])
        self.assertTrue(any("E6022" in n for n in shard["notes"]))

    def test_live_locale_classic_init_rw_rollback_and_representative_contracts(self) -> None:
        tar_root, db_path = _find_tar_and_sqlite()
        if tar_root is None or db_path is None:
            self.skipTest("Local ILCE-6400 firmware.tar_unpacked or avcam_map.sqlite not present")

        avcam_bin = tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin"
        self.assertEqual(hashlib.sha256(avcam_bin.read_bytes()).hexdigest(), AVCAM_SHA256)

        harness = lv8.LinkedHarnessV8(tar_root)
        harness.mu.mem_write(harness.tasks + 8, struct.pack("<I", 0x0021E000))
        harness.zero_struct_blob = b"\x00" * 0x2000

        # Verify genuine mov.w r0, #-1; bx lr gadget at 0x6367439e
        self.assertEqual(bytes(harness.mu.mem_read(AVCAM_NEG1_BX & ~1, 6)).hex(), "4ff0ff307047")

        # Boot genuine std::locale::_S_initialize_once() (0x63aa2cec) and verify 14 classic facets
        tp_boot: list[int] = []
        rv_init = harness._run_v8(0x63AA2CEC, None, (0, 0, 0, 0), harness.zero_low4, False, False, [], [], tp_boot, step_cap=500_000)
        self.assertIsNotNone(rv_init)
        s_classic = struct.unpack("<I", harness.mu.mem_read(0x643A8DA4, 4))[0]
        self.assertEqual(s_classic, 0x643A908C)
        refcnt, facets_ptr, facets_sz = struct.unpack("<3I", harness.mu.mem_read(s_classic, 12))
        self.assertGreaterEqual(refcnt, 1)
        self.assertEqual(facets_sz, 14)
        self.assertTrue(all(CODE_END <= f < 0x64A00000 for f in struct.unpack("<14I", harness.mu.mem_read(facets_ptr, 56))))

        harness.mu.mem_write(s_classic, struct.pack("<I", 0x100))
        harness.rw_snap = bytes(harness.mu.mem_read(CODE_END, len(harness.rw_snap)))
        harness.mu.mem_write(CODE_END | 0x80000000, harness.rw_snap)

        dirty_rw: set[int] = set()
        harness.mu.hook_add(
            UC_HOOK_MEM_WRITE,
            lambda _u, _a, addr, sz, _v, _d: [dirty_rw.add(pg) for pg in range(addr & ~0xFFF, ((addr + max(sz, 1) - 1) & ~0xFFF) + 0x1000, 0x1000)],
            begin=CODE_END,
            end=0x649FFFFF,
        )
        orig_restore = harness.restore_guest_dirty_fast

        def restore_with_rw() -> None:
            orig_restore()
            for pg in dirty_rw:
                off = pg - CODE_END
                if 0 <= off <= len(harness.rw_snap) - 0x1000:
                    harness.mu.mem_write(pg, harness.rw_snap[off : off + 0x1000])
            dirty_rw.clear()

        harness.restore_guest_dirty_fast = restore_with_rw

        index = leaf_specs.Index(db_path)
        book = lv3.WitnessBookV3(harness.img, index, db_path, REPO_ROOT)
        p0, p1, p2, p3 = harness.p0, harness.p1, harness.p2, harness.p3

        # 1. Prove all 3 std::has_facet consumers (0x63aa5e7c, 0x63aa5ec0, 0x63aa5f04) across 100% insns & edges
        for va_f in (0x63AA5E7C, 0x63AA5EC0, 0x63AA5F04):
            sz_f, _, orig_f = index.rows[va_f]
            ent_f, _w_f, cfg_f = lv6.resolve_and_decode_v6(book, va_f, sz_f, orig_f)
            local_pcs, req_edges, *_ = cfg_f
            tpcs: list[int] = []
            vis: set[int] = set()
            edg: set[tuple[int, int]] = set()
            hk = harness.mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: tpcs.append(a) if a in local_pcs else None, begin=ent_f, end=va_f + sz_f + 4)
            try:
                r1 = harness._run_v8(ent_f, None, (p0, p1, p2, p3), harness.zero_low4, False, False, [], [(p0, 4, s_classic)], tpcs)
                vis.update(tpcs)
                edg.update(zip(tpcs, tpcs[1:]))
                r2 = harness._run_v8(ent_f, None, (p0, p1, p2, p3), harness.zero_low4, False, False, [], [(p0, 4, p3), (p3, 4, 0x100), (p3 + 4, 4, p2), (p3 + 8, 4, 0)], tpcs)
                vis.update(tpcs)
                edg.update(zip(tpcs, tpcs[1:]))
                r3 = harness._run_v8(ent_f, None, (p0, p1, p2, p3), harness.zero_low4, False, False, [], [(p0, 4, p3), (p3, 4, 0x100), (p3 + 4, 4, p2), (p3 + 8, 4, 64)], tpcs, zero_structs=True)
                vis.update(tpcs)
                edg.update(zip(tpcs, tpcs[1:]))
            finally:
                harness.mu.hook_del(hk)
            self.assertEqual((r1, r2, r3), (1, 0, 0))
            self.assertEqual(vis, local_pcs)
            self.assertTrue(all(e in edg for e in req_edges))

        # 2. Prove 0x63aa205c (_S_get_c_locale, 10 insns) via dirty_rw .bss rollback + UNMAPPED->SPEC_READY 0x63b2b480 & 0x63c16ffc
        sz_c, _, orig_c = index.rows[0x63AA205C]
        ent_c, _w_c, cfg_c = lv6.resolve_and_decode_v6(book, 0x63AA205C, sz_c, orig_c)
        tp_c: list[int] = []
        vis_c: set[int] = set()
        edg_c: set[tuple[int, int]] = set()
        hk_c = harness.mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: tp_c.append(a) if a in cfg_c[0] else None, begin=ent_c, end=0x63AA205C + sz_c + 4)
        try:
            for pb_c in (False, True):
                rv_c = harness._run_v8(ent_c, None, (p0, p1, p2, p3), harness.zero_low4, pb_c, False, [0x643A8DA8], [], tp_c)
                self.assertIsNotNone(rv_c)
                vis_c.update(tp_c)
                edg_c.update(zip(tp_c, tp_c[1:]))
        finally:
            harness.mu.hook_del(hk_c)
        self.assertEqual(vis_c, cfg_c[0])
        self.assertTrue(all(e in edg_c for e in cfg_c[1]))

        # Prove UNMAPPED->SPEC_READY 0x63b2b480 ([r4 + 0x5b] & 1 byte-lane read) & 0x63c16ffc & 0x63c19c72
        sz_b, _, orig_b = index.rows[0x63B2B480]
        ent_b, _w_b, cfg_b = lv6.resolve_and_decode_v6(book, 0x63B2B480, sz_b, orig_b)
        byte_addrs: list[int] = []
        from unicorn import UC_HOOK_MEM_READ
        hm_b = harness.mu.hook_add(UC_HOOK_MEM_READ, lambda _u, _a, addr, rsz, _v, _d: byte_addrs.append(addr) if (rsz == 1 and addr not in byte_addrs) else None)
        tp_b: list[int] = []
        vis_b: set[int] = set()
        edg_b: set[tuple[int, int]] = set()
        hk_b = harness.mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: tp_b.append(a) if a in cfg_b[0] else None, begin=ent_b, end=0x63B2B480 + sz_b + 4)
        try:
            rv_b0 = harness._run_v8(ent_b, None, (p0, p1, p2, p3), harness.zero_low4, False, True, [], [], tp_b)
            self.assertIsNotNone(rv_b0)
            vis_b.update(tp_b)
            edg_b.update(zip(tp_b, tp_b[1:]))
            rv_b1 = harness._run_v8(ent_b, None, (p0, p1, p2, p3), harness.zero_low4, False, True, [], [(a, 1, 1) for a in byte_addrs], tp_b)
            self.assertIsNotNone(rv_b1)
            vis_b.update(tp_b)
            edg_b.update(zip(tp_b, tp_b[1:]))
        finally:
            harness.mu.hook_del(hm_b)
            harness.mu.hook_del(hk_b)
        self.assertEqual(vis_b, cfg_b[0])
        self.assertTrue(all(e in edg_b for e in cfg_b[1]))

        for va_u in (0x63C16FFC, 0x63C19C72):
            harness.reset_for_fn()
            sz_u, _, orig_u = index.rows[va_u]
            ent_u, w_u, cfg_u = lv6.resolve_and_decode_v6(book, va_u, sz_u, orig_u)
            local_pcs_u, req_edges_u, _c_u, cmp_u, _bs_u = cfg_u
            grade_u, _names_u, _rets_u, vis_cnt_u, _sha_u = harness.replay_v8(
                book.md_strict, ent_u, va_u + sz_u, w_u, local_pcs_u, req_edges_u, cmp_u
            )
            self.assertEqual(grade_u, "SPEC_READY", f"{va_u:#010x} did not reach SPEC_READY")
            self.assertEqual(vis_cnt_u, len(local_pcs_u))


if __name__ == "__main__":
    unittest.main()
