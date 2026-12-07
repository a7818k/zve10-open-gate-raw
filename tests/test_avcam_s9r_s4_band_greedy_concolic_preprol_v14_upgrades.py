"""Verification tests for E6023: Shard 9R Slot-4 VA-band v14 split pre-prologue extent unblocking & 6-deep greedy concolic upgrades."""
from __future__ import annotations

import glob
import hashlib
import json
import os
from pathlib import Path
import unittest

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ

from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v2_specs as lv2
from tools.research import avcam_linked_v3_specs as lv3
from tools.research import avcam_linked_v6_specs as lv6
from tools.research import avcam_linked_v8_specs as lv8

REPO_ROOT = Path(__file__).resolve().parents[1]
LEDGER_PATH = REPO_ROOT / "docs/avcam-map/s4-band-upgrades-9.jsonl"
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


class AvcamS9RS4BandGreedyConcolicPreprolV14Tests(unittest.TestCase):
    """Offline structural + live 9-binary Unicorn verification for E6023 (s4-band-upgrades-9.jsonl)."""

    def test_ledger_structure_band_disjointness_and_shard_sync(self) -> None:
        self.assertTrue(LEDGER_PATH.is_file(), f"Missing {LEDGER_PATH}")
        rows = [json.loads(line) for line in LEDGER_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(rows), 203)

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
        split_cnt = 0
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
            if "split_pre_prologue_body" in r["entry_witness"]:
                split_cnt += 1
        self.assertEqual(split_cnt, 149)

        shard = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
        fn = shard["functions"]
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], fn["total"])
        self.assertTrue(any("E6023" in n for n in shard["notes"]))

    def test_live_split_preprologue_body_extent_replay(self) -> None:
        tar_root, db_path = _find_tar_and_sqlite()
        if tar_root is None or db_path is None:
            self.skipTest("Local ILCE-6400 firmware.tar_unpacked or avcam_map.sqlite not present")

        avcam_bin = tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin"
        self.assertEqual(hashlib.sha256(avcam_bin.read_bytes()).hexdigest(), AVCAM_SHA256)

        harness = lv8.LinkedHarnessV8(tar_root)
        index = leaf_specs.Index(db_path)
        book = lv3.WitnessBookV3(harness.img, index, db_path, REPO_ROOT)
        p0, p1, p2, p3 = harness.p0, harness.p1, harness.p2, harness.p3

        for va in (0x63AB5E02, 0x63AB5E4A, 0x63BDB1A8, 0x63BDB1E4, 0x63BDB220):
            sz, _reg, origs = index.rows[va]
            res = lv6.resolve_and_decode_v6(book, va, sz, origs)
            self.assertIsNotNone(res)
            self.assertIsNone(res[2])  # truncated before split_pre_prologue_body extension
            ent_va = res[0]
            nxt_va = va + sz
            nxt_sz = index.rows[nxt_va][0]
            cfg_ext = lv2.decode_local_cfg_v2(harness.img, book.md_strict, ent_va, nxt_va + nxt_sz, max_insns=512)
            self.assertIsNotNone(cfg_ext)
            local_pcs, req_edges, *_ = cfg_ext
            self.assertIn(va, local_pcs)
            self.assertIn(nxt_va, local_pcs)

            harness.reset_for_fn()
            grade_v, _names_v, _rets_v, vis_cnt_v, _sha_v = harness.replay_v8(
                book.md_strict, ent_va, nxt_va + nxt_sz, res[1], local_pcs, req_edges, cfg_ext[3]
            )
            self.assertEqual(grade_v, "SPEC_READY", f"{va:#010x} did not reach SPEC_READY")
            self.assertEqual(vis_cnt_v, len(local_pcs))


if __name__ == "__main__":
    unittest.main()
