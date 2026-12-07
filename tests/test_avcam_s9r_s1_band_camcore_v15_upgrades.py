"""Slot-1 S9R VA-band (0x635c6000..0x63760000) 62 v15 Wide-CamCore & thread_info upgrades (E3109)."""

from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import unittest

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import (
    UC_ARCH_ARM,
    UC_HOOK_CODE,
    UC_HOOK_INTR,
    UC_HOOK_MEM_WRITE,
    UC_MODE_THUMB,
    UC_PROT_ALL,
    UC_PROT_READ,
    UC_PROT_WRITE,
    Uc,
    UcError,
)
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP

from tests.test_avcam_s9r_s4_band_wide_ops_v9_upgrades import _find_tar_and_db
from tools.research import avcam_dashboard as dashboard
from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v2_specs as lv2
from tools.research import avcam_linked_v8_specs as lv8
from tools.research import avcam_linked_v9_specs as lv9
from tools.research import avcam_s9r_tag_v3_specs as tv3

REPO_ROOT = Path(__file__).resolve().parent.parent
MAP_DIR = REPO_ROOT / "docs" / "avcam-map"
S1_UPGRADES_3_LEDGER = MAP_DIR / "s1-band-upgrades-3.jsonl"
EVIDENCE_PATH = (
    REPO_ROOT / "docs" / "evidence" / "3109-avcam-9r-s1-band-v15-camcore-and-thread-info-upgrades.md"
)

SLOT1_BAND_MIN = 0x635C6000
SLOT1_BAND_MAX = 0x63760000

POLY_VT_BX = lv8.POLY_VT_BX
SUB_VT1 = 0x20390000
SUB_VT2 = 0x20392000
SUB_D1 = 0x20590000
SUB_D2 = 0x20592000
VEC_OBJ = 0x205A0000
VEC_BUF = 0x205A2000

# Verbatim 32-byte CamCore +0x099868/+0x099870 virtual dispatcher at 0x6366381c..0x6366383c (12 insns):
CAMCORE_WIDE_DISPATCH_0X6366381C_HEX = (
    "054b092110b50446c058044a0368a2189b689847012010bd6898090070980900"
)


class S1HarnessV15(lv9.LinkedHarnessV9):
    """Slot-1 S9R v15 VM: thread_info->task, 1.5-MiB CamCore VT/DATA arenas, std::vector arena, locale, and .data/.bss rollback."""

    def __init__(self, tar_root: Path) -> None:
        self._dirty_rw: set[int] = set()
        self._dirty_m7: set[int] = set()
        super().__init__(tar_root)
        if 0x70000000 not in {b for b, _e, _p in self.mu.mem_regions()}:
            self.mu.mem_map(0x70000000, 0x02000000, UC_PROT_READ | UC_PROT_WRITE)
        self.mu.hook_add(
            UC_HOOK_INTR,
            lambda u, intno, _d: u.reg_write(UC_ARM_REG_R0, 0) if intno == 2 else None,
        )
        self.zero_struct_blob = b"\x00" * 0x2000

        for mod in (False, True):
            self.set_uipc_mode(mod)
            for ti_base in range((self.sp_init - 0x20000) & ~0x1FFF, (self.sp_init + 0x4000) & ~0x1FFF, 0x2000):
                if 0x00200000 <= ti_base < 0x00890000:
                    self.mu.mem_write(ti_base + 0xC, struct.pack("<I", self.tasks))
            self.mu.mem_write(self.tasks + 8, struct.pack("<I", self.tasks + 0x100))
            self.mu.mem_write(self.tasks + 0x100, struct.pack("<I", 0))
            if mod:
                self.low_ram_snap_s1 = bytes(self.mu.mem_read(0x00200000, 0x690000))
            else:
                self.low_ram_snap_s0 = bytes(self.mu.mem_read(0x00200000, 0x690000))
        self.set_uipc_mode(False)

        vt2_pg = struct.pack("<I", POLY_VT_BX) + b"\x00" * 4092
        vt1_pg = struct.pack("<I", POLY_VT_BX) + struct.pack("<I", SUB_VT2) * 1023
        cam_vt_pg = struct.pack("<I", SUB_VT1) * 1024
        for pg, blob in ((SUB_VT2, vt2_pg), (SUB_VT1, vt1_pg)):
            self.mu.mem_write(pg, blob)
            self.tracked_boot_pages[pg] = blob
        for pg in range(0x20200000, 0x20380000, 0x1000):
            self.mu.mem_write(pg, cam_vt_pg)
            self.tracked_boot_pages[pg] = cam_vt_pg

        d2_pg = struct.pack("<I", SUB_VT2) * 1024
        d1_pg = struct.pack("<I", SUB_D2) * 1024
        cam_d_pg = struct.pack("<I", SUB_D1) * 1024
        for pg, blob in ((SUB_D2, d2_pg), (SUB_D1, d1_pg)):
            self.mu.mem_write(pg, blob)
            self.tracked_boot_pages[pg] = blob
        for pg in range(0x20400000, 0x20580000, 0x1000):
            self.mu.mem_write(pg, cam_d_pg)
            self.tracked_boot_pages[pg] = cam_d_pg

        vec_buf_pg = struct.pack("<I", SUB_VT2) * 32 + b"\x00" * (4096 - 128)
        vec_triples = struct.pack("<3I", VEC_BUF, VEC_BUF + 0x10, VEC_BUF + 0x80) * 85
        vec_obj_pg = struct.pack("<I", POLY_VT_BX) + vec_triples[:4092]
        self.mu.mem_write(VEC_BUF, vec_buf_pg)
        self.tracked_boot_pages[VEC_BUF] = vec_buf_pg
        self.mu.mem_write(VEC_OBJ, vec_obj_pg)
        self.tracked_boot_pages[VEC_OBJ] = vec_obj_pg

        tp_b: list[int] = []
        self._run_v8(0x63AA2CEC, None, (0, 0, 0, 0), self.zero_low4, False, False, [], [], tp_b, step_cap=500_000)
        self.s_classic = struct.unpack("<I", self.mu.mem_read(0x643A8DA4, 4))[0]
        if lv9.CODE_END <= self.s_classic < 0x64A00000:
            self.mu.mem_write(self.s_classic, struct.pack("<I", 0x100))

        self.rw_snap = bytes(self.mu.mem_read(lv9.CODE_END, len(self.rw_snap)))
        self.mu.mem_write(lv9.CODE_END | 0x80000000, self.rw_snap)

        def _on_w(_u, _a, addr: int, sz: int, _v: int, _d: object) -> None:
            for pg in range(addr & ~0xFFF, ((addr + max(sz, 1) - 1) & ~0xFFF) + 0x1000, 0x1000):
                if lv9.CODE_END <= pg < lv9.CODE_END + len(self.rw_snap):
                    self._dirty_rw.add(pg)
                elif 0x70000000 <= pg < 0x72000000:
                    self._dirty_m7.add(pg)

        self.mu.hook_add(UC_HOOK_MEM_WRITE, _on_w, begin=lv9.CODE_END, end=0x72000000)
        self.dirty_pages.clear()
        self._dirty_rw.clear()
        self._dirty_m7.clear()

    def restore_guest_dirty_fast(self) -> None:
        for pg in list(self.dirty_pages):
            try:
                self.mu.mem_read(pg, 1)
            except UcError:
                self.dirty_pages.discard(pg)
        super().restore_guest_dirty_fast()
        for pg in self._dirty_rw:
            off = pg - lv9.CODE_END
            if 0 <= off <= len(self.rw_snap) - 0x1000:
                self.mu.mem_write(pg, self.rw_snap[off : off + 0x1000])
        self._dirty_rw.clear()
        for pg in self._dirty_m7:
            self.mu.mem_write(pg, b"\x00" * 0x1000)
        self._dirty_m7.clear()

    def reset_for_fn(self) -> None:
        for pg in list(self.dirty_pages):
            try:
                self.mu.mem_read(pg, 1)
            except UcError:
                self.dirty_pages.discard(pg)
        super().reset_for_fn()

    def verify_spec_record(self, rec: dict, md_strict: Cs) -> bool:
        entry_va = int(rec.get("entry_va", rec["va"]), 16)
        end_va = int(rec["end_va"], 16)
        cfg = lv2.decode_local_cfg_v2(self.img, md_strict, entry_va, end_va, max_insns=768)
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
        cur_mode: list = [None, None]
        try:
            self.set_uipc_mode(False)
            for spec in rec["profile_specs"]:
                vt = int(spec["vt"], 16) if spec["vt"] is not None else None
                init_m = bool(spec["init_m"])
                q_ids = [int(x, 16) for x in spec.get("q_ids", [])]
                mode_key = [init_m, tuple(q_ids)]
                if cur_mode != mode_key:
                    self.set_uipc_mode(init_m)
                    if init_m and q_ids:
                        self._reg_both_queues(q_ids, self.avcam_ret0_cb)
                        for pg in list(self.dirty_pages):
                            if 0x00100000 <= pg < 0x00890000:
                                self.tracked_boot_pages[pg] = bytes(self.mu.mem_read(pg, 0x1000))
                                self.dirty_pages.discard(pg)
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
                    step_cap=16_000,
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


class OfflineS9RS1BandCamCoreV15UpgradesTests(unittest.TestCase):
    """Offline CI checks for s1-band-upgrades-3.jsonl and verbatim 0x63663820 wide-CamCore replay."""

    def test_s1_band_upgrades_3_ledger_is_valid_sorted_and_disjoint(self) -> None:
        self.assertTrue(S1_UPGRADES_3_LEDGER.is_file())
        self.assertTrue(EVIDENCE_PATH.is_file())

        shards = dashboard.load_shards(MAP_DIR)
        dashboard.validate(shards, dashboard.load_denominators(MAP_DIR))
        fn = shards["9R"]["functions"]
        self.assertEqual(fn["total"], 56782)
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], 56782)
        self.assertTrue(any("E3109" in n for n in shards["9R"]["notes"]))

        rows = leaf_specs.read_ledger(S1_UPGRADES_3_LEDGER)
        self.assertEqual(len(rows), 62)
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
            if p.name == S1_UPGRADES_3_LEDGER.name:
                continue
            for rec in leaf_specs.read_ledger(p):
                other_up_vas.add(int(rec["va"], 16))
        self.assertEqual(set(vas) & other_up_vas, set())

    def test_verbatim_camcore_wide_dispatch_0x63663820_in_unicorn(self) -> None:
        """Execute verbatim 0x6366381c..0x63663832 (+0x099868 / +0x099870 CamCore dispatch) in Unicorn."""
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x63660000, 0x10000, UC_PROT_ALL)
        mu.mem_map(0x20200000, 0x100000, UC_PROT_ALL)
        mu.mem_map(0x20390000, 0x10000, UC_PROT_ALL)

        mu.mem_write(0x6366381C, bytes.fromhex(CAMCORE_WIDE_DISPATCH_0X6366381C_HEX))
        # Genuine bx lr stub at 0x63664000 for sub-object virtual slot +0x8
        mu.mem_write(0x63664000, bytes.fromhex("7047"))
        cam_base = 0x20240000
        sub_obj = 0x20390000
        vt_base = 0x20391000
        mu.mem_write(cam_base + 0x099868, struct.pack("<I", sub_obj))
        mu.mem_write(sub_obj, struct.pack("<I", vt_base))
        mu.mem_write(vt_base + 8, struct.pack("<I", 0x63664001))

        visited: set[int] = set()
        captured_args: list[tuple[int, int, int]] = []
        stop_va = 0x2039F000

        def _on_code(u, addr: int, _sz: int, _d: object) -> None:
            if 0x6366381C <= addr <= 0x63663832:
                visited.add(addr)
            elif addr == 0x63664000:
                captured_args.append(
                    (u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1), u.reg_read(UC_ARM_REG_R2))
                )

        mu.hook_add(UC_HOOK_CODE, _on_code)
        mu.reg_write(UC_ARM_REG_SP, 0x2039E000)
        mu.reg_write(UC_ARM_REG_LR, stop_va | 1)
        mu.reg_write(UC_ARM_REG_R0, cam_base)
        mu.emu_start(0x6366381C | 1, stop_va, count=100)

        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 1)
        self.assertEqual(len(visited), 12)
        self.assertEqual(captured_args, [(sub_obj, 9, cam_base + 0x099870)])


class LiveS9RS1BandCamCoreV15UpgradesTests(unittest.TestCase):
    """Live 7-binary Unicorn cold-replay verification of all 62 s1-band-upgrades-3.jsonl contracts."""

    def test_live_all_62_s1_band_v15_upgrades(self) -> None:
        found = _find_tar_and_db()
        if found is None:
            self.skipTest("Local extracted firmware / avcam_map.sqlite not present")
        tar_root, db_path = found

        harness = S1HarnessV15(tar_root)
        self.assertEqual(
            hashlib.sha256(harness.img).hexdigest(),
            "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e",
        )
        md_strict = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md_strict.detail = True

        rows = leaf_specs.read_ledger(S1_UPGRADES_3_LEDGER)
        self.assertEqual(len(rows), 62)
        for rec in rows:
            self.assertTrue(harness.verify_spec_record(rec, md_strict), f"Verification failed on {rec['va']}")


if __name__ == "__main__":
    unittest.main()
