"""Verification tests for E6024: Shard 9R Slot-4 VA-band v15 C++ containers & uncapped 6-deep greedy concolic upgrades."""
from __future__ import annotations

import glob
import hashlib
import json
import os
from pathlib import Path
import unittest

from unicorn import UC_HOOK_CODE

from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v3_specs as lv3
from tools.research import avcam_linked_v6_specs as lv6
from tools.research import avcam_linked_v9_specs as lv9

REPO_ROOT = Path(__file__).resolve().parents[1]
LEDGER_PATH = REPO_ROOT / "docs/avcam-map/s4-band-upgrades-10.jsonl"
SHARD_PATH = REPO_ROOT / "docs/avcam-map/shards/S9R_residue.json"
AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"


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


class AvcamS9RS4BandContainersTrueGreedyV15Tests(unittest.TestCase):
    """Offline structural + live 9-binary Unicorn verification for E6024 (s4-band-upgrades-10.jsonl)."""

    def test_ledger_structure_band_disjointness_and_shard_sync(self) -> None:
        self.assertTrue(LEDGER_PATH.is_file(), f"Missing {LEDGER_PATH}")
        rows = [json.loads(line) for line in LEDGER_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(rows), 40)
        self.assertEqual(sum(r["body_insns"] for r in rows), 3769)
        self.assertEqual(sum(r["cond_branches"] for r in rows), 276)

        prior_sr: set[int] = set()
        for p in sorted(glob.glob(str(REPO_ROOT / "docs/avcam-map/*.jsonl"))):
            if Path(p).resolve() == LEDGER_PATH.resolve():
                continue
            if any(x in Path(p).name for x in ("tag-contracts", "camera-build", "live-mmio")):
                continue
            for ln in Path(p).read_text(encoding="utf-8").splitlines():
                if not ln.strip():
                    continue
                o = json.loads(ln)
                if "va" in o:
                    st = o.get("state") or ("SPEC_READY" if ("leaf_spec" in o.get("roles", []) or o.get("status") == "proven") else "DECOMPILED")
                    if st == "SPEC_READY":
                        prior_sr.add(int(o["va"], 16))

        prev_va = -1
        for r in rows:
            va = int(r["va"], 16)
            self.assertGreater(va, prev_va)
            prev_va = va
            self.assertGreaterEqual(va, 0x63AA0000)
            self.assertLess(va, 0x63C40000)
            self.assertNotIn(va, prior_sr)
            self.assertEqual(r["from_state"], "DECOMPILED")
            self.assertEqual(r["state"], "SPEC_READY")
            self.assertEqual(r["visited_insns"], r["body_insns"])
            self.assertGreaterEqual(len(r["clean_profiles"]), 2)

        shard = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
        fn = shard["functions"]
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], fn["total"])
        self.assertTrue(any("E6024" in n for n in shard["notes"]))

    def test_live_std_vector_span_and_pair_contracts(self) -> None:
        tar_root, db_path = _find_tar_and_sqlite()
        if tar_root is None or db_path is None:
            self.skipTest("Local ILCE-6400 firmware.tar_unpacked or avcam_map.sqlite not present")

        avcam_bin = tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin"
        self.assertEqual(hashlib.sha256(avcam_bin.read_bytes()).hexdigest(), AVCAM_SHA256)

        harness = lv9.LinkedHarnessV9(tar_root)
        index = leaf_specs.Index(db_path)
        book = lv3.WitnessBookV3(harness.img, index, db_path, REPO_ROOT)
        p0, p1, p2, p3, lvl1 = harness.p0, harness.p1, harness.p2, harness.p3, harness.lvl1

        # 1. Verify multi-row split-body extent decoding & replay at 0x63bdfa20 (24 insns, 1 branch)
        from tools.research import avcam_linked_v2_specs as lv2
        all_vas = sorted(index.rows)
        sz_m, _, orig_m = index.rows[0x63BDFA20]
        res_m = lv6.resolve_and_decode_v6(book, 0x63BDFA20, sz_m, orig_m)
        self.assertIsNotNone(res_m)
        self.assertIsNone(res_m[2])  # truncated before multi-row body extension
        ent_m = res_m[0]
        pos_m = all_vas.index(0x63BDFA20)
        cfg_m = None
        end_m = 0x63BDFA20 + sz_m
        for hop in (1, 2, 3):
            nva = all_vas[pos_m + hop]
            nsz = index.rows[nva][0]
            cand_cfg = lv2.decode_local_cfg_v2(harness.img, book.md_strict, ent_m, nva + nsz, max_insns=512)
            if cand_cfg is not None and 0x63BDFA20 in cand_cfg[0]:
                cfg_m = cand_cfg
                end_m = nva + nsz
                break
        self.assertIsNotNone(cfg_m)
        local_pcs_m, req_edges_m, *_ = cfg_m
        tp_m: list[int] = []
        vis_m: set[int] = set()
        edg_m: set[tuple[int, int]] = set()
        hk_m = harness.mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: tp_m.append(a) if a in local_pcs_m else None, begin=ent_m, end=end_m + 4)
        try:
            for zs_m in (False, True):
                harness.reset_for_fn()
                rv_m = harness._run_v9(ent_m, None, (p0, p1, p2, p3), harness.zero_low4, zs_m, zs_m, [], [], tp_m, zero_structs=not zs_m)
                self.assertIsNotNone(rv_m)
                vis_m.update(tp_m)
                edg_m.update(zip(tp_m, tp_m[1:]))
        finally:
            harness.mu.hook_del(hk_m)
        self.assertEqual(vis_m, local_pcs_m)
        self.assertTrue(all(e in edg_m for e in req_edges_m))


if __name__ == "__main__":
    unittest.main()
