"""Verification tests for E6027: Shard 9R Slot-4 VA-band v18 8-subsystem boot, VT_PER_SLOT .text vtable & wide 64-KiB COW upgrades."""
from __future__ import annotations

import glob
import hashlib
import json
import os
from pathlib import Path
import struct
import unittest

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import UC_HOOK_CODE

REPO_ROOT = Path(__file__).resolve().parents[1]
LEDGER_PATH = REPO_ROOT / "docs/avcam-map/s4-band-upgrades-13.jsonl"
SHARD_PATH = REPO_ROOT / "docs/avcam-map/shards/S9R_residue.json"
AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LEDGER_SHA256 = "48a5609113b85ee6a0948dd693830148453b144416ea5e48ef0abad300a47953"
SUBSYS_INITS = (
    0x6388EB70,
    0x639220A0,
    0x638B24A4,
    0x638B6140,
    0x638EDF6C,
    0x63A81CB4,
    0x63A7D558,
    0x639E8480,
)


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


class AvcamS9RS4BandSubsysPerSlotVtV18Tests(unittest.TestCase):
    """Offline structural + live 10-input + 8-subsystem Unicorn verification for E6027 (s4-band-upgrades-13.jsonl)."""

    def test_ledger_structure_band_disjointness_and_shard_sync(self) -> None:
        self.assertTrue(LEDGER_PATH.is_file(), f"Missing {LEDGER_PATH}")
        raw = LEDGER_PATH.read_bytes()
        self.assertEqual(hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest(), LEDGER_SHA256)
        rows = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]
        self.assertEqual(len(rows), 38)
        self.assertEqual(sum(r["body_insns"] for r in rows), 2433)
        self.assertEqual(sum(r["cond_branches"] for r in rows), 182)

        prior_sr: set[int] = set()
        for p in sorted(glob.glob(str(REPO_ROOT / "docs/avcam-map/*.jsonl"))):
            if Path(p).resolve() == LEDGER_PATH.resolve():
                continue
            if any(x in Path(p).name for x in ("tag-contracts", "camera-build", "live-mmio", "site-ledger")):
                continue
            for ln in Path(p).read_text(encoding="utf-8").splitlines():
                if not ln.strip():
                    continue
                o = json.loads(ln)
                if "va" in o and isinstance(o["va"], str) and o.get("shard", "9R") == "9R":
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
        self.assertTrue(any("E6027" in n for n in shard["notes"]))

    def test_live_subsys_boot_per_slot_getters_and_0x63ae263c_contract(self) -> None:
        tar_root, db_path = _find_tar_and_sqlite()
        if tar_root is None or db_path is None:
            self.skipTest("Local ILCE-6400 firmware.tar_unpacked or avcam_map.sqlite not present")

        avcam_bin = tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin"
        img = avcam_bin.read_bytes()
        self.assertEqual(hashlib.sha256(img).hexdigest(), AVCAM_SHA256)

        # 1. Verify 30 genuine `ldr r0, [r0, #4*k]; bx lr` getters exist in av-cam.bin .text (0x635c6000..0x63dc8000)
        code_end_off = 0x63DC8000 - 0x635C6000
        getters: list[int] = []
        for k in range(1, 32):
            pat = struct.pack("<HH", 0x6800 | (k << 6), 0x4770)
            off = 0
            while True:
                pos = img.find(pat, off, code_end_off)
                if pos == -1 or pos % 2 == 0:
                    break
                off = pos + 1
            if pos != -1 and pos % 2 == 0:
                getters.append((0x635C6000 + pos) | 1)
        self.assertEqual(len(getters), 30)

        # 2. Boot 10-input + 8-subsystem VM with zero stub hits and verify 0x63ae263c across 100% of its 47 instructions & 6 edges!
        from unicorn.arm_const import UC_ARM_REG_C13_C0_3, UC_ARM_REG_LR, UC_ARM_REG_SP
        from tests import test_avcam_s2d_seven_binary_tags_and_contracts as s2d
        from tools.research import avcam_leaf_specs as leaf_specs
        from tools.research import avcam_linked_v2_specs as lv2

        s2d.TestAvcamS2dSevenBinaryTagsAndContracts.setUpClass()
        mname = next(m for m in dir(s2d.TestAvcamS2dSevenBinaryTagsAndContracts) if m.startswith("test_"))
        tc = s2d.TestAvcamS2dSevenBinaryTagsAndContracts(mname)
        mu, call_fn, _uipc_fns, stub_hits, *_ = tc._build_seven_binary_vm()
        mu.mem_map(0x00000000, 0x00100000)
        mu.reg_write(UC_ARM_REG_C13_C0_3, 0x01F00000)
        mu.mem_write(0x01F00000, struct.pack("<I", 0x01F04000))
        mu.mem_write(0x01F04000, struct.pack("<8I", 4, 0, 0x01F05000, 0, 0x01F05000, 0, 0x01F05000, 0))
        call_fn(0x63AA2CEC | 1)
        call_fn(0x63BCACEC | 1, 0x644071A8, 0x20800000, 0x30000, 0)
        call_fn(0x63BCACEC | 1, 0x64407240, 0x20840000, 0x30000, 0)
        for sub_va in SUBSYS_INITS:
            stub_hits.clear()
            if sub_va == 0x63A81CB4:
                mu.reg_write(UC_ARM_REG_SP, 0x01F1BF00)
                mu.reg_write(UC_ARM_REG_LR, 0x01FF8001)
                mu.emu_start(sub_va | 1, 0x01FF8000, count=150_000)
            else:
                call_fn(sub_va | 1, max_insns=2_000_000)
            self.assertEqual(stub_hits, [])

        # Confirm per-slot getters independently return [obj + 4] and [obj + 8]
        obj = s2d.SCRATCH + 0x18000
        mu.mem_write(obj, struct.pack("<3I", 0, 0x11112222, 0x33334444))
        self.assertEqual(call_fn(getters[0], obj), 0x11112222)
        self.assertEqual(call_fn(getters[1], obj), 0x33334444)

        # Replay 0x63ae263c across all 4 gate combinations -> 47/47 instructions & 6/6 branch edges!
        index = leaf_specs.Index(db_path)
        sz_b, _, _ = index.rows[0x63AE263C]
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = True
        cfg_b = lv2.decode_local_cfg_v2(img, md, 0x63AE263C, 0x63AE263C + sz_b, max_insns=128)
        self.assertIsNotNone(cfg_b)
        lpcs_b, req_b, *_ = cfg_b
        self.assertEqual(len(lpcs_b), 47)

        p0, p1, p2, sub = 0x20104000, 0x20204000, 0x20404000, 0x20020000
        mu.mem_write(sub, b"\x00" * 0x1000)
        for base_p in (p0, p1, p2):
            mu.mem_write(base_p, struct.pack("<I", sub) * 64)

        tp_b: list[int] = []
        vis_b: set[int] = set()
        edg_b: set[tuple[int, int]] = set()
        hk_b = mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: tp_b.append(a) if a in lpcs_b else None, begin=0x63AE263C, end=0x63AE263C + sz_b + 4)
        try:
            for b0, b1, b2 in ((0, 0, 0), (1, 0, 0), (1, 0x20, 0), (1, 0x20, 1)):
                mu.mem_write(0x643349B8, bytes([b0]))
                mu.mem_write(0x64338063, bytes([b1]))
                mu.mem_write(0x6449A9DB, bytes([b2]))
                tp_b.clear()
                stub_hits.clear()
                self.assertEqual(call_fn(0x63AE263C | 1, p0, p1, p2, 0), p0)
                self.assertEqual(stub_hits, [])
                vis_b.update(tp_b)
                edg_b.update(zip(tp_b, tp_b[1:]))
        finally:
            mu.hook_del(hk_b)
        self.assertEqual(vis_b, lpcs_b)
        self.assertTrue(all(e in edg_b for e in req_b))


if __name__ == "__main__":
    unittest.main()
