"""Verification tests for E6025: Shard 9R Slot-4 VA-band v16 non-overlapping UIPC vpools, assert-crash guard & .data fptr upgrades."""
from __future__ import annotations

import glob
import hashlib
import json
import os
from pathlib import Path
import struct
import unittest

from unicorn import UC_HOOK_CODE

from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v2_specs as lv2
from tools.research import avcam_linked_v3_specs as lv3
from tools.research import avcam_linked_v9_specs as lv9

REPO_ROOT = Path(__file__).resolve().parents[1]
LEDGER_PATH = REPO_ROOT / "docs/avcam-map/s4-band-upgrades-11.jsonl"
SHARD_PATH = REPO_ROOT / "docs/avcam-map/shards/S9R_residue.json"
AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LEDGER_SHA256 = "44bf531b2a96fffe977bdf59ce19d682483da690b3f34d715d725a7c8f93e761"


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


class AvcamS9RS4BandUipcVpoolV16Tests(unittest.TestCase):
    """Offline structural + live 9-binary Unicorn verification for E6025 (s4-band-upgrades-11.jsonl)."""

    def test_ledger_structure_band_disjointness_and_shard_sync(self) -> None:
        self.assertTrue(LEDGER_PATH.is_file(), f"Missing {LEDGER_PATH}")
        raw = LEDGER_PATH.read_bytes().replace(b"\r\n", b"\n")
        self.assertEqual(hashlib.sha256(raw).hexdigest(), LEDGER_SHA256)
        rows = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]
        self.assertEqual(len(rows), 38)
        self.assertEqual(sum(r["body_insns"] for r in rows), 2358)
        self.assertEqual(sum(r["cond_branches"] for r in rows), 110)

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
                if "va" in o and o.get("shard", "9R") == "9R":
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
        self.assertTrue(any("E6025" in n for n in shard["notes"]))

    def test_live_non_overlapping_uipc_vpool_and_data_pointer_contracts(self) -> None:
        tar_root, db_path = _find_tar_and_sqlite()
        if tar_root is None or db_path is None:
            self.skipTest("Local ILCE-6400 firmware.tar_unpacked or avcam_map.sqlite not present")

        avcam_bin = tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin"
        self.assertEqual(hashlib.sha256(avcam_bin.read_bytes()).hexdigest(), AVCAM_SHA256)

        harness = lv9.LinkedHarnessV9(tar_root)
        # Wire task_struct->stack (+0x08 -> 0x0021e000) and re-run k_uipc_init/k_osal_init from s0 with non-overlapping 1-MiB arenas
        harness.set_uipc_mode(False)
        harness.mu.mem_write(harness.tasks + 8, struct.pack("<I", 0x0021E000))
        harness.low_ram_snap_s0 = bytes(harness.mu.mem_read(0x00200000, 0x690000))
        harness.uipc_reg = 0x00300000
        harness._call_arm(harness.uipc_fns["k_uipc_init"])
        harness.uipc_reg = 0x00400000
        harness._call_arm(harness.uipc_fns["k_osal_init"])
        harness.mod_snap_s1 = bytes(harness.mu.mem_read(0x00100000, 0x100000))
        harness.low_ram_snap_s1 = bytes(harness.mu.mem_read(0x00200000, 0x690000))
        harness.km_boot_s1 = harness.kmalloc_cur[0]
        harness.set_uipc_mode(True)

        # 1. Verify live osal_valloc_msg_wait via 0x63b1ce9c returns 1 with allocated message VA in [0x00300000, 0x00500000)
        harness.stub_hits.clear()
        harness.unhandled_ext_hits.clear()
        harness.mu.mem_write(0x20010000, struct.pack("<I", 0))
        rv_alloc = harness._call_arm(0x63B1CE9C | 1, 0x20010000, 0x40, 0, 0)
        self.assertEqual(rv_alloc, 1)
        alloc_msg = struct.unpack("<I", bytes(harness.mu.mem_read(0x20010000, 4)))[0]
        self.assertGreaterEqual(alloc_msg, 0x00300000)
        self.assertLess(alloc_msg, 0x00500000)
        self.assertEqual(harness.stub_hits, [])
        self.assertEqual(harness.unhandled_ext_hits, [])

        # Confirm Sony runtime fatal-assert byte at 0x643b66d7 (read by 0x63b1c02c) is 0
        self.assertEqual(bytes(harness.mu.mem_read(0x643B66D7, 1))[0], 0)

        index = leaf_specs.Index(db_path)
        book = lv3.WitnessBookV3(harness.img, index, db_path, REPO_ROOT)

        # 2. Verify UIPC sender 0x63b137fc (28 insns, 1 branch: both vpool-alloc success and OOM/SONY_ASSERT arms)
        sz_u, _, _ = index.rows[0x63B137FC]
        cfg_u = lv2.decode_local_cfg_v2(harness.img, book.md_strict, 0x63B137FC, 0x63B137FC + sz_u, max_insns=256)
        self.assertIsNotNone(cfg_u)
        lpcs_u, req_u, *_ = cfg_u
        tp_u: list[int] = []
        vis_u: set[int] = set()
        edg_u: set[tuple[int, int]] = set()
        hk_u = harness.mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: tp_u.append(a) if a in lpcs_u else None, begin=0x63B137FC, end=0x63B137FC + sz_u + 4)
        try:
            for init_mode in (True, False):
                harness.set_uipc_mode(init_mode)
                rv_u = harness._run_v9(0x63B137FC, None, (harness.p0, harness.p1, 0, 0), harness.zero_low4, False, False, [], [], tp_u)
                self.assertIsNotNone(rv_u)
                self.assertEqual(harness.stub_hits, [])
                vis_u.update(tp_u)
                edg_u.update(zip(tp_u, tp_u[1:]))
        finally:
            harness.mu.hook_del(hk_u)
            harness.set_uipc_mode(True)
        self.assertEqual(vis_u, lpcs_u)
        self.assertTrue(all(e in edg_u for e in req_u))

        # 3. Verify relocated .data descriptor fptr witness & 100% branch coverage at 0x63be0430 (ent=0x63be042c, slot=0x64577a4c)
        slot_ptr = struct.unpack("<I", bytes(harness.mu.mem_read(0x64577A4C, 4)))[0]
        self.assertEqual(slot_ptr, 0x63BE042C | 1)
        sz_d, _, _ = index.rows[0x63BE0430]
        cfg_d = lv2.decode_local_cfg_v2(harness.img, book.md_strict, 0x63BE042C, 0x63BE0430 + sz_d, max_insns=256)
        self.assertIsNotNone(cfg_d)
        lpcs_d, req_d, *_ = cfg_d
        tp_d: list[int] = []
        vis_d: set[int] = set()
        edg_d: set[tuple[int, int]] = set()
        hk_d = harness.mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: tp_d.append(a) if a in lpcs_d else None, begin=0x63BE042C, end=0x63BE0430 + sz_d + 4)
        try:
            for zs_d in (False, True):
                harness.reset_for_fn()
                rv_d = harness._run_v9(0x63BE042C, None, (harness.p0, harness.p1, 0, 0), harness.zero_low4, zs_d, zs_d, [], [], tp_d, zero_structs=not zs_d)
                self.assertIsNotNone(rv_d)
                self.assertEqual(harness.stub_hits, [])
                vis_d.update(tp_d)
                edg_d.update(zip(tp_d, tp_d[1:]))
        finally:
            harness.mu.hook_del(hk_d)
        self.assertEqual(vis_d, lpcs_d)
        self.assertTrue(all(e in edg_d for e in req_d))


if __name__ == "__main__":
    unittest.main()
