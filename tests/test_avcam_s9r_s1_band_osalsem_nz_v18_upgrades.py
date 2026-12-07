"""Slot-1 S9R VA-band (0x635c6000..0x63760000) 50 v18 out-struct, OPS_OBJ & NZ-graph upgrades (E3112)."""

from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import unittest

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, UC_PROT_ALL, Uc, UcError
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_SP

from tests.test_avcam_s9r_s1_band_10bin_v16_upgrades import (
    VT4K_BX,
    VT4K_NEG1,
    VT4K_RET0,
    VT4K_RET1,
)
from tests.test_avcam_s9r_s1_band_uipc_vpool_v17_upgrades import S1HarnessV17
from tests.test_avcam_s9r_s4_band_wide_ops_v9_upgrades import _find_tar_and_db
from tools.research import avcam_dashboard as dashboard
from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v2_specs as lv2
from tools.research import avcam_linked_v9_specs as lv9
from tools.research import avcam_s9r_tag_v3_specs as tv3

REPO_ROOT = Path(__file__).resolve().parent.parent
MAP_DIR = REPO_ROOT / "docs" / "avcam-map"
S1_UPGRADES_6_LEDGER = MAP_DIR / "s1-band-upgrades-6.jsonl"
EVIDENCE_PATH = (
    REPO_ROOT
    / "docs"
    / "evidence"
    / "3112-avcam-9r-s1-band-v18-osalsem-outstruct-and-nzgraph-upgrades.md"
)

SLOT1_BAND_MIN = 0x635C6000
SLOT1_BAND_MAX = 0x63760000

AVCAM_WR_R1_00 = 0x638E4A57  # str r0, [r1, #0x00]; bx lr
AVCAM_WR_R1_04 = 0x63D2BB7F  # str r0, [r1, #0x04]; movs r0, #0; bx lr
AVCAM_WR_R1_14 = 0x63C11AB9  # str r0, [r1, #0x14]; bx lr
AVCAM_WR_R1_20 = 0x6373C7A9  # str r2, [r1, #0x20]; bx lr

AVCAM_R3_WR_R1_00 = 0x635EEC5D      # str r3, [r1]; bx lr
AVCAM_R3_WR_R1_04 = 0x63C063CF      # str r3, [r1, #4]; bx lr
AVCAM_R3_WR_R1_08 = 0x6375507B      # str r3, [r1, #8]; bx lr
AVCAM_R3_WR_R1_0C = 0x636FF3D1      # str r3, [r1, #0xc]; bx lr
AVCAM_R3_WR_R1_10 = 0x63C079B9      # str r3, [r1, #0x10]; bx lr
AVCAM_R3_WR_R1_18 = 0x63601487      # str r3, [r1, #0x18]; bx lr
AVCAM_R3_WR_R1_1C2024 = 0x63630059  # str r3, [r1, #0x1c]; strh r3, [r1, #0x20]; str r3, [r1, #0x24]; bx lr
AVCAM_R3_WR_R2_00 = 0x6367CC1B      # str r3, [r2]; bx lr

VT4K_WR_00 = 0x20608010
VT4K_WR_04 = 0x2060A010
VT4K_WR_14 = 0x2060C010
VT4K_WR_20 = 0x2060E010
VT4K_R3_WR_00 = 0x20610010
VT4K_R3_WR_04 = 0x20612010
VT4K_R3_WR_08 = 0x20614010
VT4K_R3_WR_0C = 0x20616010
VT4K_R3_WR_10 = 0x20618010
VT4K_R3_WR_18 = 0x2061A010
VT4K_R3_WR_1C2024 = 0x2061C010
VT4K_R3_WR_R2_00 = 0x2061E010

NZ_P0 = 0x20620104
NZ_P1 = 0x20630104
NZ_L1 = 0x20640104
NZ_L2 = 0x20650104

OPS_OBJ_RET0 = 0x20660010
OPS_OBJ_RET1 = 0x20662010
OPS_OBJ_NEG1 = 0x20664010

# Verbatim 58-byte singleton virtual out-struct caller 0x635e50b8..0x635e50f2 + r3 writer 0x63630058:
OUTSTRUCT_CALLER_0X635E50B8_HEX = (
    "00b591b0002140226846d3f05ce30b2300932cf2ecf269460368db699847"
    "089828b10448784430f209f24ef2010011b000bd00bf69e689000129"
)
LEAF_R3_WR_1C2024_0X63630058_HEX = "cb610b844b627047"


class S1HarnessV18(S1HarnessV17):
    """10-binary Slot-1 S9R v18 VM: r3-based [r1/r2+off] writer vtables, OPS_OBJ, and 3-level all-byte-nonzero graphs."""

    def __init__(self, tar_root: Path) -> None:
        super().__init__(tar_root)
        ita_hdr = struct.pack("<4I", 0, 0, 0x644E5CE8, 0)
        for vt_va, fn_cb in (
            (VT4K_WR_00, AVCAM_WR_R1_00),
            (VT4K_WR_04, AVCAM_WR_R1_04),
            (VT4K_WR_14, AVCAM_WR_R1_14),
            (VT4K_WR_20, AVCAM_WR_R1_20),
            (VT4K_R3_WR_00, AVCAM_R3_WR_R1_00),
            (VT4K_R3_WR_04, AVCAM_R3_WR_R1_04),
            (VT4K_R3_WR_08, AVCAM_R3_WR_R1_08),
            (VT4K_R3_WR_0C, AVCAM_R3_WR_R1_0C),
            (VT4K_R3_WR_10, AVCAM_R3_WR_R1_10),
            (VT4K_R3_WR_18, AVCAM_R3_WR_R1_18),
            (VT4K_R3_WR_1C2024, AVCAM_R3_WR_R1_1C2024),
            (VT4K_R3_WR_R2_00, AVCAM_R3_WR_R2_00),
        ):
            blob = ita_hdr + struct.pack("<I", fn_cb) * 1020
            self.mu.mem_write(vt_va - 16, blob)
            for pg_vt in ((vt_va - 16) & ~0xFFF, vt_va & ~0xFFF):
                self.tracked_boot_pages[pg_vt] = bytes(self.mu.mem_read(pg_vt, 0x1000))

        nz_leaf_pg = b"\x01" * 0x1000
        nz_l1_pg = struct.pack("<I", NZ_L2) * 1024
        nz_p_pg = struct.pack("<I", NZ_L1) * 1024
        for base_nz, pg_blob in (
            (0x20650000, nz_leaf_pg),
            (0x20640000, nz_l1_pg),
            (0x20630000, nz_p_pg),
            (0x20620000, nz_p_pg),
        ):
            for pg_off in range(0, 0x8000, 0x1000):
                self.mu.mem_write(base_nz + pg_off, pg_blob)
                self.tracked_boot_pages[base_nz + pg_off] = pg_blob
        for nz_vt_obj in (NZ_P0, NZ_P1, NZ_L1, NZ_L2, NZ_L2 + 0x200, NZ_L2 + 0x400):
            self.mu.mem_write(nz_vt_obj, struct.pack("<I", VT4K_BX))
            pg0 = nz_vt_obj & ~0xFFF
            self.tracked_boot_pages[pg0] = bytes(self.mu.mem_read(pg0, 0x1000))

        for ops_va, vt_target in (
            (OPS_OBJ_RET0, VT4K_RET0),
            (OPS_OBJ_RET1, VT4K_RET1),
            (OPS_OBJ_NEG1, VT4K_NEG1),
        ):
            ops_blob = struct.pack("<I", vt_target) * 1024
            self.mu.mem_write(ops_va - 16, ops_blob)
            for pg_ops in ((ops_va - 16) & ~0xFFF, (ops_va + 0xFF0) & ~0xFFF):
                self.tracked_boot_pages[pg_ops] = bytes(self.mu.mem_read(pg_ops, 0x1000))

        self.dirty_pages.clear()
        self._dirty_ko.clear()
        self._dirty_rw.clear()
        self._dirty_m7.clear()

    def _signal_osal_sems(self, osem_ids: list[int]) -> None:
        for sid in osem_ids[:8]:
            for _ in range(4):
                try:
                    self._call_arm(0x104CA8, sid, 0, 0, 0)
                except UcError:
                    break
        for pg in list(self._dirty_ko):
            if 0x00100000 <= pg < 0x00890000:
                self.tracked_boot_pages[pg] = bytes(self.mu.mem_read(pg, 0x1000))
        self._dirty_ko.clear()

    def verify_spec_record_v18(self, rec: dict, md_strict: Cs) -> bool:
        entry_va = int(rec.get("entry_va", rec["va"]), 16)
        end_va = int(rec["end_va"], 16)
        cfg = lv2.decode_local_cfg_v2(self.img, md_strict, entry_va, end_va, max_insns=864)
        if cfg is None:
            return False
        local_pcs, req_edges_raw, *_ = cfg
        if len(local_pcs) != rec["body_insns"]:
            return False
        body_bytes = b"".join(
            bytes(next(md_strict.disasm(self.img[pc - lv9.BASE : pc - lv9.BASE + 4], pc)).bytes)
            for pc in sorted(local_pcs)
        )
        if hashlib.sha256(body_bytes).hexdigest() != rec["body_sha256"]:
            return False
        dead = tv3.find_unsatisfiable_partition_edges(self.img, md_strict, local_pcs, req_edges_raw)
        req_edges = [e for e in req_edges_raw if e not in dead]
        min_pc = min(entry_va, min(local_pcs))
        end_bound = max(end_va, max(local_pcs) + 4)

        tpcs: list[int] = []
        hk = self.mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: tpcs.append(a) if a in local_pcs else None,
            begin=min_pc,
            end=end_bound,
        )
        clean_vis: set[int] = set()
        clean_edg: set[tuple[int, int]] = set()
        rets: list[str] = []
        cur_mode: list = [None, None, None, None, None, None, None]
        try:
            self.set_uipc_mode(False)
            for spec in rec["profile_specs"]:
                vt = int(spec["vt"], 16) if spec["vt"] is not None else None
                init_m = bool(spec["init_m"])
                q_ids = [int(x, 16) for x in spec.get("q_ids", [])]
                q_cb_mode = int(spec.get("q_cb_mode", 0))
                osem_ids = [int(x, 16) for x in spec.get("osem_ids", [])]
                flg_ids = [int(x, 16) for x in spec.get("flg_ids", [])]
                flg_ptn = int(spec.get("flg_ptn", "0x0"), 16)
                sem_ids = [int(x, 16) for x in spec.get("sem_ids", [])]
                mode_key = [
                    init_m,
                    tuple(q_ids),
                    q_cb_mode,
                    tuple(osem_ids),
                    tuple(flg_ids),
                    flg_ptn,
                    tuple(sem_ids),
                ]
                if cur_mode != mode_key:
                    self.set_uipc_mode(init_m)
                    if init_m and q_ids:
                        cb_fn = AVCAM_WR_R1_14 if q_cb_mode == 1 else self.avcam_ret0_cb
                        self._reg_both_queues(q_ids, cb_fn)
                        for pg in list(self._dirty_ko):
                            if 0x00100000 <= pg < 0x00890000:
                                self.tracked_boot_pages[pg] = bytes(self.mu.mem_read(pg, 0x1000))
                        self._dirty_ko.clear()
                    if init_m and osem_ids:
                        self._signal_osal_sems(osem_ids)
                    if flg_ids or sem_ids:
                        self._setup_liro_objs(flg_ids, flg_ptn, sem_ids)
                    cur_mode = mode_key
                regs = tuple(int(x, 16) for x in spec["regs"])
                lf = self.one_low4 if spec["lf"] == 1 else self.zero_low4
                zero_bss = [int(x, 16) for x in spec.get("zero_bss", [])]
                bp = [(int(a, 16), int(rsz), int(mv, 16)) for a, rsz, mv in spec.get("bp", [])]
                rv = self._run_v8(
                    entry_va,
                    vt,
                    regs,
                    lf,
                    bool(spec["pbss"]),
                    bool(spec["trc"]),
                    zero_bss,
                    bp,
                    tpcs,
                    zero_structs=bool(spec["zs"]),
                    step_cap=18_000,
                )
                if rv is None:
                    return False
                rets.append(f"{rv:#010x}")
                clean_vis.update(tpcs)
                clean_edg.update(zip(tpcs, tpcs[1:]))
        finally:
            self.mu.hook_del(hk)
            self.set_uipc_mode(False)
        return (
            len(rets) >= 2
            and rets == rec["sample_returns"]
            and clean_vis == local_pcs
            and all(e in clean_edg for e in req_edges)
        )


class OfflineS9RS1BandOsalsemNzV18UpgradesTests(unittest.TestCase):
    """Offline CI checks for s1-band-upgrades-6.jsonl and verbatim 0x635e50b8 + 0x63630059 replay."""

    def test_s1_band_upgrades_6_ledger_is_valid_sorted_and_disjoint(self) -> None:
        self.assertTrue(S1_UPGRADES_6_LEDGER.is_file())
        self.assertTrue(EVIDENCE_PATH.is_file())

        shards = dashboard.load_shards(MAP_DIR)
        dashboard.validate(shards, dashboard.load_denominators(MAP_DIR))
        fn = shards["9R"]["functions"]
        self.assertEqual(fn["total"], 56782)
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], 56782)
        self.assertTrue(any("E3112" in n for n in shards["9R"]["notes"]))

        rows = leaf_specs.read_ledger(S1_UPGRADES_6_LEDGER)
        self.assertEqual(len(rows), 50)
        vas = [int(r["va"], 16) for r in rows]
        self.assertEqual(vas, sorted(set(vas)))
        self.assertTrue(all(SLOT1_BAND_MIN <= v < SLOT1_BAND_MAX for v in vas))

        for r in rows:
            self.assertEqual(r["from_state"], "DECOMPILED")
            self.assertEqual(r["state"], "SPEC_READY")
            self.assertEqual(r["visited_insns"], r["body_insns"])
            self.assertGreaterEqual(len(r["clean_profiles"]), 2)
            self.assertEqual(len(r["profile_specs"]), len(r["clean_profiles"]))

        prior_dec_vas: set[int] = set()
        for p in sorted(MAP_DIR.glob("*functions*.jsonl")):
            for rec in leaf_specs.read_ledger(p):
                st = rec.get("state") or ("DECOMPILED" if "decompiled" in p.name else "SPEC_READY")
                if st == "DECOMPILED":
                    prior_dec_vas.add(int(rec["va"], 16))
        self.assertTrue(set(vas).issubset(prior_dec_vas))

        other_up_vas: set[int] = set()
        for p in sorted(MAP_DIR.glob("*upgrades*.jsonl")):
            if p.name == S1_UPGRADES_6_LEDGER.name:
                continue
            for rec in leaf_specs.read_ledger(p):
                other_up_vas.add(int(rec["va"], 16))
        self.assertEqual(set(vas) & other_up_vas, set())

    def test_verbatim_outstruct_caller_0x635e50b8_with_r3_writer_in_unicorn(self) -> None:
        """Execute verbatim 0x635e50b8..0x635e50ea across both [sp+0x20]==0 and [sp+0x20]!=0 arms."""
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x635E0000, 0x10000, UC_PROT_ALL)
        mu.mem_map(0x63630000, 0x10000, UC_PROT_ALL)
        mu.mem_map(0x63AB0000, 0x10000, UC_PROT_ALL)
        mu.mem_map(0x63C10000, 0x10000, UC_PROT_ALL)
        mu.mem_map(0x20000000, 0x20000, UC_PROT_ALL)

        mu.mem_write(0x635E50B8, bytes.fromhex(OUTSTRUCT_CALLER_0X635E50B8_HEX))
        mu.mem_write(0x63630058, bytes.fromhex(LEAF_R3_WR_1C2024_0X63630058_HEX))
        # ARM memset at 0x63ab877c (decrements r2 to 0, demonstrating why r3-based writer is needed)
        mu.mem_write(
            0x63AB877C,
            bytes.fromhex("000052e31eff2f010030a0e30130c0e4012052e2fcffff1a1eff2fe1"),
        )
        # Singleton getter 0x63c116a6 returns object @ 0x20010000; logger 0x63c154f4 returns 0
        # 0x63c116a6 % 4 == 2 -> ldr r0, [pc, #4] (01 48); bx lr (70 47); nop (00 bf); .word 0x20010000 @ 0x63c116ac
        mu.mem_write(0x63C116A6, bytes.fromhex("0148704700bf") + struct.pack("<I", 0x20010000))
        mu.mem_write(0x63C154F4, bytes.fromhex("00207047"))
        # No-op bx lr at 0x635e5100
        mu.mem_write(0x635E5100, bytes.fromhex("7047"))

        visited: set[int] = set()
        stop_va = 0x2000F000
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, addr, _sz, _d: visited.add(addr) if 0x635E50B8 <= addr <= 0x635E50EA else None,
        )

        # Arm 1: singleton vtable[+0x1c] = no-op bx lr -> [sp + 0x20] stays 0 -> returns 0
        vt_addr = 0x20011000
        mu.mem_write(0x20010000, struct.pack("<I", vt_addr))
        mu.mem_write(vt_addr + 0x1C, struct.pack("<I", 0x635E5101))
        mu.reg_write(UC_ARM_REG_SP, 0x2000E000)
        mu.reg_write(UC_ARM_REG_LR, stop_va | 1)
        mu.emu_start(0x635E50B8 | 1, stop_va, count=300)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)

        # Arm 2: singleton vtable[+0x1c] = 0x63630059 (str r3,[r1,#0x1c]; strh r3,[r1,#0x20]; ...) -> returns 0xe001
        mu.mem_write(vt_addr + 0x1C, struct.pack("<I", AVCAM_R3_WR_R1_1C2024))
        mu.reg_write(UC_ARM_REG_SP, 0x2000E000)
        mu.reg_write(UC_ARM_REG_LR, stop_va | 1)
        mu.emu_start(0x635E50B8 | 1, stop_va, count=300)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0xE001)
        self.assertEqual(len(visited), 21)


class LiveS9RS1BandOsalsemNzV18UpgradesTests(unittest.TestCase):
    """Live 10-binary Unicorn cold-replay verification of all 50 s1-band-upgrades-6.jsonl contracts."""

    def test_live_all_50_s1_band_v18_upgrades(self) -> None:
        found = _find_tar_and_db()
        if found is None or found[0] is None or found[1] is None:
            self.skipTest("Local extracted firmware / avcam_map.sqlite not present")
        tar_root, db_path = found

        harness = S1HarnessV18(tar_root)
        self.assertEqual(
            hashlib.sha256(harness.img).hexdigest(),
            "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e",
        )
        md_strict = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md_strict.detail = True

        rows = leaf_specs.read_ledger(S1_UPGRADES_6_LEDGER)
        self.assertEqual(len(rows), 50)
        for rec in rows:
            self.assertTrue(harness.verify_spec_record_v18(rec, md_strict), f"Verification failed on {rec['va']}")


if __name__ == "__main__":
    unittest.main()
