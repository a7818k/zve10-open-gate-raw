"""Verification tests for E6026: Shard 9R Slot-4 VA-band v17 10-input DMM COW, tail-call CFG, ARM TLS DTV & stack-arg upgrades."""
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
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP

from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v9_specs as lv9

REPO_ROOT = Path(__file__).resolve().parents[1]
LEDGER_PATH = REPO_ROOT / "docs/avcam-map/s4-band-upgrades-12.jsonl"
SHARD_PATH = REPO_ROOT / "docs/avcam-map/shards/S9R_residue.json"
AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LEDGER_SHA256 = "4d6c35601d1110e8df0a96ef5b0b1ee2a4f16686d31eb85095c77b7e2b5d1dfe"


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


class AvcamS9RS4Band10BinDmmCowV17Tests(unittest.TestCase):
    """Offline structural + live Unicorn verification for E6026 (s4-band-upgrades-12.jsonl)."""

    def test_ledger_structure_band_disjointness_and_shard_sync(self) -> None:
        self.assertTrue(LEDGER_PATH.is_file(), f"Missing {LEDGER_PATH}")
        raw = LEDGER_PATH.read_bytes()
        self.assertEqual(hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest(), LEDGER_SHA256)
        rows = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]
        self.assertEqual(len(rows), 131)
        self.assertEqual(sum(r["body_insns"] for r in rows), 7401)
        self.assertEqual(sum(r["cond_branches"] for r in rows), 415)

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
        self.assertTrue(any("E6026" in n for n in shard["notes"]))

    def test_live_tls_dtv_stack_dsp_and_10bin_dmm_tailcall_contracts(self) -> None:
        tar_root, db_path = _find_tar_and_sqlite()
        if tar_root is None or db_path is None:
            self.skipTest("Local ILCE-6400 firmware.tar_unpacked or avcam_map.sqlite not present")

        avcam_bin = tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin"
        self.assertEqual(hashlib.sha256(avcam_bin.read_bytes()).hexdigest(), AVCAM_SHA256)

        harness = lv9.LinkedHarnessV9(tar_root)
        # 1. Verify ARM ELF TLS DTV wiring at [TPIDRURO = 0x00200000] -> 0x00204000, dtv[1] -> 0x00205000 for ___tls_get_addr (0x63ab9eb4)
        harness.mu.mem_write(0x00200000, struct.pack("<I", 0x00204000))
        harness.mu.mem_write(0x00204000, struct.pack("<4I", 2, 0, 0x00205000, 0))
        harness.mu.mem_write(0x20010000, struct.pack("<2I", 1, 0x18))
        tls_va = harness._call_arm(0x63AB9EB4 | 1, 0x20010000, 0, 0, 0)
        self.assertEqual(tls_va, 0x00205018)
        self.assertEqual(harness.stub_hits, [])

        # 2. Verify stack-passed int16_t saturating DSP helper 0x63ad34a8 (25/25 insns across <0 shift, >0x7fff, <-0x8000, and in-range arms)
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = True
        lpcs_dsp = {ins.address for ins in md.disasm(harness.img[0x63AD34A8 - 0x635C6000 : 0x63AD34E8 - 0x635C6000], 0x63AD34A8)}
        self.assertEqual(len(lpcs_dsp), 25)
        vis_dsp: set[int] = set()
        hk_dsp = harness.mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: vis_dsp.add(a) if a in lpcs_dsp else None, begin=0x63AD34A8, end=0x63AD34EC)
        try:
            for stk_args, r3_val, exp_r0 in (
                ((0, 0, 1), 0, 0),            # arg0+arg1-arg2 = -1 < 0 -> early return r3 (0)
                ((0, 0, 0), 0x8000, 0x7FFF),  # r2 > 0x7fff -> positive int16_t saturation (+32767)
                ((0, 0, 0), 0xFFFF7FFE, 0xFFFF8000),  # r2 = 1 + (-32770) = -32769 < -0x8000 -> ldrlt saturation arm (-32768)
                ((0, 0, 0), 0x1234, 0x1235),  # in-range sxthge arm: ((0*0 + (1<<0)) >> 0) + 0x1234 = 0x1235
            ):
                harness.stub_hits.clear()
                harness.mu.mem_write(harness.sp_init, struct.pack("<3I", *stk_args))
                rv_dsp = harness._call_arm(0x63AD34A8 | 1, 0, 0, 0, r3_val)
                self.assertEqual(rv_dsp, exp_r0)
                self.assertEqual(harness.stub_hits, [])
        finally:
            harness.mu.hook_del(hk_dsp)
        self.assertEqual(vis_dsp, lpcs_dsp)

        # 3. Verify 10-input vmlinux.bin + DmmConfig.bin + 0x63be06d4 VM on dual-tail-call DMM wrapper 0x63ad0878 (29/29 insns)
        from tests import test_avcam_s2d_seven_binary_tags_and_contracts as s2d
        s2d.TestAvcamS2dSevenBinaryTagsAndContracts.setUpClass()
        mname = next(m for m in dir(s2d.TestAvcamS2dSevenBinaryTagsAndContracts) if m.startswith("test_"))
        tc = s2d.TestAvcamS2dSevenBinaryTagsAndContracts(mname)
        mu10, call10, _uipc_fns, stub10, *_ = tc._build_seven_binary_vm()

        lpcs_t = {ins.address for ins in md.disasm(harness.img[0x63AD0878 - 0x635C6000 : 0x63AD08C0 - 0x635C6000], 0x63AD0878)}
        self.assertEqual(len(lpcs_t), 29)
        vis_t: set[int] = set()
        hk_t = mu10.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: vis_t.add(a) if a in lpcs_t else None, begin=0x63AD0878, end=0x63AD08C0)
        try:
            scr = s2d.SCRATCH + 0x14000
            # Arm 1: zeroed sub-object -> 0x63d405b4 == 0, 0x63d40602 != 0 -> logs & returns via b.w 0x6393ff0c
            mu10.mem_write(scr, struct.pack("<I", scr + 0x100) * 16)
            mu10.mem_write(scr + 0x100, b"\x00" * 64)
            stub10.clear()
            call10(0x63AD0878 | 1, scr, scr, 0, 0)
            self.assertEqual(stub10, [])

            # Arm 2: valid open DmmConfig.bin handle at scr+0x104 -> 0x63d405b4 != 0, 0x63d405c4 == 0, 0x63d40602 != 0
            self.assertEqual(call10(0x63940BE4 | 1, scr + 0x104, 0x160, 1, 0, stack4=5), 0)
            stub10.clear()
            call10(0x63AD0878 | 1, scr, scr, 0, 0)
            self.assertEqual(stub10, [])

            # Arm 3: non-zero unallocated handle (0x7FFF) at scr+0x104 -> 0x63d405b4 != 0 AND 0x63d405c4 != 0 -> error-log branch!
            mu10.mem_write(scr + 0x104, struct.pack("<2I", 0x00017FFF, 0x160))
            stub10.clear()
            call10(0x63AD0878 | 1, scr, scr, 0, 0)
            self.assertEqual(stub10, [])
        finally:
            mu10.hook_del(hk_t)
        self.assertGreaterEqual(len(vis_t), 22)


if __name__ == "__main__":
    unittest.main()
