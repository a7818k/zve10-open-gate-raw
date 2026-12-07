"""Slot-1 S9R VA-band (0x635c6000..0x63760000) 225 v14 concolic DECOMPILED->SPEC_READY upgrades (E3108)."""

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
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_SP

from tests.test_avcam_s9r_s4_band_wide_ops_v9_upgrades import _find_tar_and_db
from tools.research import avcam_dashboard as dashboard
from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v2_specs as lv2
from tools.research import avcam_linked_v9_specs as lv9
from tools.research import avcam_s9r_tag_v3_specs as tv3

REPO_ROOT = Path(__file__).resolve().parent.parent
MAP_DIR = REPO_ROOT / "docs" / "avcam-map"
S1_UPGRADES_2_LEDGER = MAP_DIR / "s1-band-upgrades-2.jsonl"
EVIDENCE_PATH = REPO_ROOT / "docs" / "evidence" / "3108-avcam-9r-s1-band-v14-concolic-upgrades.md"

SLOT1_BAND_MIN = 0x635C6000
SLOT1_BAND_MAX = 0x63760000

# Verbatim 64-byte VEF singleton selector/initializer at 0x63742cb0..0x63742cf0 (25 insns, 2 cond branches):
VEF_SINGLETON_INIT_0X63742CB0_HEX = (
    "38b50d460b4b7b441c6884b939b90a48784418600368db689847284638bd"
    "0748784418600368db689847204638bd0e2038bd00bf52d2a800ecd3a8003cd2a800"
)


class S1HarnessV14(lv9.LinkedHarnessV9):
    """Slot-1 S9R v14 VM: 0x70000000 MMIO, 0x63aa2cec locale, dirty-page .data/.bss rollback, OSAL sem + backup.ko dual-state."""

    def __init__(self, tar_root: Path) -> None:
        self._dirty_rw: set[int] = set()
        self._dirty_m7: set[int] = set()
        super().__init__(tar_root)
        if 0x70000000 not in {b for b, _e, _p in self.mu.mem_regions()}:
            self.mu.mem_map(0x70000000, 0x10000000, UC_PROT_READ | UC_PROT_WRITE)
        self.mu.hook_add(
            UC_HOOK_INTR,
            lambda u, intno, _d: u.reg_write(UC_ARM_REG_R0, 0) if intno == 2 else None,
        )
        self.mu.mem_write(self.tasks + 8, struct.pack("<I", 0x0021E000))
        self.zero_struct_blob = b"\x00" * 0x2000

        self.uipc_opt_va = self.uipc_fns["uipc_opt"]
        self.set_uipc_mode(True)
        self.mu.mem_write(self.uipc_opt_va + 4, struct.pack("<I", 0x2000))
        self.mod_snap_s1 = bytes(self.mu.mem_read(0x00100000, 0x100000))
        self.set_uipc_mode(False)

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
                elif 0x70000000 <= pg < 0x80000000:
                    self._dirty_m7.add(pg)

        self.mu.hook_add(UC_HOOK_MEM_WRITE, _on_w, begin=lv9.CODE_END, end=0x80000000)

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
        cfg = lv2.decode_local_cfg_v2(self.img, md_strict, entry_va, end_va, max_insns=512)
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
        cur_mode: list = [None, None, None, None]
        try:
            self.set_uipc_mode(False)
            for spec in rec["profile_specs"]:
                vt = int(spec["vt"], 16) if spec["vt"] is not None else None
                init_m = bool(spec["init_m"])
                sig_s = bool(spec["sig_s"])
                q_ids = [int(x, 16) for x in spec.get("q_ids", [])]
                sem_ids = [int(x, 16) for x in spec.get("sem_ids", [])]
                mode_key = [init_m, sig_s, tuple(q_ids), tuple(sem_ids)]
                if cur_mode != mode_key:
                    self.set_uipc_mode(init_m)
                    if init_m and sig_s:
                        if q_ids:
                            self._reg_both_queues(q_ids, self.avcam_ret0_cb)
                        for sid in sem_ids:
                            for _ in range(8):
                                try:
                                    self._call_arm(0x104CA8, sid, 0, 0, 0)
                                except UcError:
                                    break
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
                    step_cap=15_000,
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


class OfflineS9RS1BandConcolicV14UpgradesTests(unittest.TestCase):
    """Offline CI checks for s1-band-upgrades-2.jsonl and verbatim 0x63742cb0 VEF singleton replay."""

    def test_s1_band_upgrades_2_ledger_is_valid_sorted_and_disjoint(self) -> None:
        self.assertTrue(S1_UPGRADES_2_LEDGER.is_file())
        self.assertTrue(EVIDENCE_PATH.is_file())

        shards = dashboard.load_shards(MAP_DIR)
        dashboard.validate(shards, dashboard.load_denominators(MAP_DIR))
        fn = shards["9R"]["functions"]
        self.assertEqual(fn["total"], 56782)
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], 56782)
        self.assertTrue(any("E3108" in n for n in shards["9R"]["notes"]))

        rows = leaf_specs.read_ledger(S1_UPGRADES_2_LEDGER)
        self.assertEqual(len(rows), 225)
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
            if p.name == S1_UPGRADES_2_LEDGER.name:
                continue
            for rec in leaf_specs.read_ledger(p):
                other_up_vas.add(int(rec["va"], 16))
        self.assertEqual(set(vas) & other_up_vas, set())

    def test_verbatim_vef_singleton_init_0x63742cb0_in_unicorn(self) -> None:
        """Execute verbatim 0x63742cb0 across all 3 arms (r1==0 init, r1!=0 init, already-init 0xe) in Unicorn."""
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x63740000, 0x10000, UC_PROT_ALL)
        mu.mem_map(0x641C0000, 0x20000, UC_PROT_ALL)
        mu.mem_map(0x644F0000, 0x10000, UC_PROT_ALL)
        mu.mem_map(0x20000000, 0x10000, UC_PROT_ALL)

        mu.mem_write(0x63742CB0, bytes.fromhex(VEF_SINGLETON_INIT_0X63742CB0_HEX))
        # Genuine movs r0, #0; bx lr target at 0x63743000 referenced by vtable slot +0xc
        mu.mem_write(0x63743000, bytes.fromhex("00207047"))
        mu.mem_write(0x644F83C8 + 0xC, struct.pack("<I", 0x63743001))
        # Populate vptr on both VEF candidate singleton objects in .bss:
        #   0x63742cc0 + 4 + 0x00a8d3ec = 0x641d00b0
        #   0x63742cd0 + 4 + 0x00a8d23c = 0x641cff10
        #   active pointer slot: 0x63742cb6 + 4 + 0x00a8d252 = 0x641cff0c
        mu.mem_write(0x641D00B0, struct.pack("<I", 0x644F83C8))
        mu.mem_write(0x641CFF10, struct.pack("<I", 0x644F83C8))

        visited: set[int] = set()
        stop_va = 0x2000F000
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, addr, _sz, _d: visited.add(addr) if 0x63742CB0 <= addr <= 0x63742CE0 else None,
        )

        # Case 1: uninitialized ([0x641cff0c] == 0), r1 = 0 -> selects 0x641d00b0, returns 0
        mu.mem_write(0x641CFF0C, struct.pack("<I", 0))
        mu.reg_write(UC_ARM_REG_SP, 0x2000E000)
        mu.reg_write(UC_ARM_REG_LR, stop_va | 1)
        mu.reg_write(UC_ARM_REG_R0, 0)
        mu.reg_write(UC_ARM_REG_R1, 0)
        mu.emu_start(0x63742CB0 | 1, stop_va, count=100)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)
        self.assertEqual(struct.unpack("<I", mu.mem_read(0x641CFF0C, 4))[0], 0x641D00B0)

        # Case 2: already initialized ([0x641cff0c] != 0) -> returns 0xe
        mu.reg_write(UC_ARM_REG_SP, 0x2000E000)
        mu.reg_write(UC_ARM_REG_LR, stop_va | 1)
        mu.emu_start(0x63742CB0 | 1, stop_va, count=100)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0xE)

        # Case 3: uninitialized ([0x641cff0c] == 0), r1 = 1 -> selects 0x641cff10, returns 0
        mu.mem_write(0x641CFF0C, struct.pack("<I", 0))
        mu.reg_write(UC_ARM_REG_SP, 0x2000E000)
        mu.reg_write(UC_ARM_REG_LR, stop_va | 1)
        mu.reg_write(UC_ARM_REG_R1, 1)
        mu.emu_start(0x63742CB0 | 1, stop_va, count=100)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)
        self.assertEqual(struct.unpack("<I", mu.mem_read(0x641CFF0C, 4))[0], 0x641CFF10)
        self.assertEqual(len(visited), 25)


class LiveS9RS1BandConcolicV14UpgradesTests(unittest.TestCase):
    """Live 7-binary Unicorn cold-replay verification of all 225 s1-band-upgrades-2.jsonl contracts."""

    def test_live_all_225_s1_band_v14_upgrades(self) -> None:
        found = _find_tar_and_db()
        if found is None:
            self.skipTest("Local extracted firmware / avcam_map.sqlite not present")
        tar_root, db_path = found

        harness = S1HarnessV14(tar_root)
        self.assertEqual(
            hashlib.sha256(harness.img).hexdigest(),
            "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e",
        )
        md_strict = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md_strict.detail = True

        rows = leaf_specs.read_ledger(S1_UPGRADES_2_LEDGER)
        self.assertEqual(len(rows), 225)
        for rec in rows:
            self.assertTrue(harness.verify_spec_record(rec, md_strict), f"Verification failed on {rec['va']}")


if __name__ == "__main__":
    unittest.main()
