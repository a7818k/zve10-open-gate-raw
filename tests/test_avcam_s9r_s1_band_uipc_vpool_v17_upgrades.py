"""Slot-1 S9R VA-band (0x635c6000..0x63760000) 143 v17 Live UIPC vpool & sync-msg upgrades (E3111)."""

from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import unittest

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, UC_MODE_THUMB, UC_PROT_ALL, Uc, UcError
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP

from tests.test_avcam_s9r_s1_band_10bin_v16_upgrades import S1HarnessV16
from tests.test_avcam_s9r_s4_band_wide_ops_v9_upgrades import _find_tar_and_db
from tools.research import avcam_dashboard as dashboard
from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v2_specs as lv2
from tools.research import avcam_linked_v9_specs as lv9
from tools.research import avcam_s9r_tag_v3_specs as tv3

REPO_ROOT = Path(__file__).resolve().parent.parent
MAP_DIR = REPO_ROOT / "docs" / "avcam-map"
S1_UPGRADES_5_LEDGER = MAP_DIR / "s1-band-upgrades-5.jsonl"
EVIDENCE_PATH = (
    REPO_ROOT
    / "docs"
    / "evidence"
    / "3111-avcam-9r-s1-band-v17-uipc-vpool-and-utimer-sync-upgrades.md"
)

SLOT1_BAND_MIN = 0x635C6000
SLOT1_BAND_MAX = 0x63760000

# Verbatim 48-byte utimer_kif_delay (0x00910041) synchronous IPC wrapper at 0x635e0c3c..0x635e0c6c:
UTIMER_DELAY_SYNC_0X635E0C3C_HEX = (
    "10b528248ab0002122466846d7f098e5064869464cf2503200230094"
    "cde90623fcf7e0fb00b905980ab010bd41009100"
)


class S1HarnessV17(S1HarnessV16):
    """10-binary Slot-1 S9R v17 VM: non-overlapping k_uipc_init (0x300000) + k_osal_init (0x400000) live vpools & 3-state liro.ko."""

    def __init__(self, tar_root: Path) -> None:
        super().__init__(tar_root)
        self.set_uipc_mode(False)
        self.mu.mem_write(self.tasks + 8, struct.pack("<I", 0x0021E000))
        self.low_ram_snap_s0 = bytes(self.mu.mem_read(0x00200000, 0x690000))
        self.uipc_reg = 0x00300000
        self._call_arm(self.uipc_fns["k_uipc_init"])
        self.uipc_reg = 0x00400000
        self._call_arm(self.uipc_fns["k_osal_init"])
        self.kmalloc_cur[0] = max(self.kmalloc_cur[0], 0x00520000)
        self.km_boot_s1 = self.kmalloc_cur[0]
        self.mod_snap_s1 = bytes(self.mu.mem_read(0x00100000, 0x100000))
        self.low_ram_snap_s1 = bytes(self.mu.mem_read(0x00200000, 0x690000))
        self.set_uipc_mode(False)

        self.dirty_pages.clear()
        self._dirty_ko.clear()
        self._dirty_rw.clear()
        self._dirty_m7.clear()

    def _setup_liro_objs(self, flg_ids: list[int], flg_ptn: int, sem_ids: list[int]) -> None:
        cflg_va = 0x2000F800
        csem_va = 0x2000F820
        self.mu.mem_write(cflg_va, struct.pack("<2I", 2, flg_ptn & 0xFFFFFFFF))
        self.mu.mem_write(csem_va, struct.pack("<3I", 0, 4, 8))
        for fid in flg_ids[:6]:
            try:
                self._call_arm(0x635DCF14 | 1, fid, cflg_va, 0, 0)
                if flg_ptn:
                    self._call_arm(0x635DCF30 | 1, fid, flg_ptn & 0xFFFFFFFF, 0, 0)
            except UcError:
                pass
        for sid in sem_ids[:6]:
            try:
                self._call_arm(0x635DCE6C | 1, sid, csem_va, 0, 0)
            except UcError:
                pass
        for pg in list(self._dirty_ko):
            if 0x00100000 <= pg < 0x00890000:
                self.tracked_boot_pages[pg] = bytes(self.mu.mem_read(pg, 0x1000))
        self._dirty_ko.clear()

    def set_uipc_mode(self, initialized: bool) -> None:
        for pg in [p for p in self.tracked_boot_pages if 0x00100000 <= p < 0x00890000]:
            del self.tracked_boot_pages[pg]
        if hasattr(self, "_dirty_ko"):
            self._dirty_ko.clear()
        super().set_uipc_mode(initialized)

    def verify_spec_record_v17(self, rec: dict, md_strict: Cs) -> bool:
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
        cur_mode: list = [None, None, None, None, None]
        try:
            self.set_uipc_mode(False)
            for spec in rec["profile_specs"]:
                vt = int(spec["vt"], 16) if spec["vt"] is not None else None
                init_m = bool(spec["init_m"])
                q_ids = [int(x, 16) for x in spec.get("q_ids", [])]
                flg_ids = [int(x, 16) for x in spec.get("flg_ids", [])]
                flg_ptn = int(spec.get("flg_ptn", "0x0"), 16)
                sem_ids = [int(x, 16) for x in spec.get("sem_ids", [])]
                mode_key = [init_m, tuple(q_ids), tuple(flg_ids), flg_ptn, tuple(sem_ids)]
                if cur_mode != mode_key:
                    self.set_uipc_mode(init_m)
                    if init_m and q_ids:
                        self._reg_both_queues(q_ids, self.avcam_ret0_cb)
                        for pg in list(self._dirty_ko):
                            if 0x00100000 <= pg < 0x00890000:
                                self.tracked_boot_pages[pg] = bytes(self.mu.mem_read(pg, 0x1000))
                        self._dirty_ko.clear()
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


class OfflineS9RS1BandUipcVpoolV17UpgradesTests(unittest.TestCase):
    """Offline CI checks for s1-band-upgrades-5.jsonl and verbatim 0x635e0c3c utimer sync-msg replay."""

    def test_s1_band_upgrades_5_ledger_is_valid_sorted_and_disjoint(self) -> None:
        self.assertTrue(S1_UPGRADES_5_LEDGER.is_file())
        self.assertTrue(EVIDENCE_PATH.is_file())

        shards = dashboard.load_shards(MAP_DIR)
        dashboard.validate(shards, dashboard.load_denominators(MAP_DIR))
        fn = shards["9R"]["functions"]
        self.assertEqual(fn["total"], 56782)
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], 56782)
        self.assertTrue(any("E3111" in n for n in shards["9R"]["notes"]))

        rows = leaf_specs.read_ledger(S1_UPGRADES_5_LEDGER)
        self.assertEqual(len(rows), 143)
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
            if p.name == S1_UPGRADES_5_LEDGER.name:
                continue
            for rec in leaf_specs.read_ledger(p):
                other_up_vas.add(int(rec["va"], 16))
        self.assertEqual(set(vas) & other_up_vas, set())

    def test_verbatim_utimer_sync_delay_0x635e0c3c_in_unicorn(self) -> None:
        """Execute verbatim 0x635e0c3c..0x635e0c66 across both UIPC E_OK and OOM (-1023) arms in Unicorn."""
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x635D0000, 0x20000, UC_PROT_ALL)
        mu.mem_map(0x63AB0000, 0x10000, UC_PROT_ALL)
        mu.mem_map(0x20000000, 0x10000, UC_PROT_ALL)

        mu.mem_write(0x635E0C3C, bytes.fromhex(UTIMER_DELAY_SYNC_0X635E0C3C_HEX))
        # ARM memset at 0x63ab877c (blx switches to ARM): zero [r0..r0+r2) and bx lr
        #   e3520000 cmp r2, #0; 012fff1e bxeq lr; e3a03000 mov r3, #0; e4c03001 strb r3, [r0], #1;
        #   e2522001 subs r2, r2, #1; 1afffffc bne -16; e12fff1e bx lr
        mu.mem_write(
            0x63AB877C,
            bytes.fromhex("000052e31eff2f010030a0e30130c0e4012052e2fcffff1a1eff2fe1"),
        )

        visited: set[int] = set()
        stop_va = 0x2000F000
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, addr, _sz, _d: visited.add(addr) if 0x635E0C3C <= addr <= 0x635E0C66 else None,
        )

        # Arm 1: 0x635dd420 writes reply status 7 to [r1 + 0x14] and returns 0 (E_OK)
        #   movs r3, #7 (07 23); str r3, [r1, #0x14] (4b 61); movs r0, #0 (00 20); bx lr (70 47)
        mu.mem_write(0x635DD420, bytes.fromhex("07234b6100207047"))
        mu.reg_write(UC_ARM_REG_SP, 0x2000E000)
        mu.reg_write(UC_ARM_REG_LR, stop_va | 1)
        mu.emu_start(0x635E0C3C | 1, stop_va, count=300)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 7)

        # Arm 2: 0x635dd420 returns 0xfffffc01 (-1023 OOM) -> skips ldr r0, [sp, #0x14]
        mu.mem_write(0x635DD420, bytes.fromhex("0048704701fcffff"))
        mu.ctl_remove_cache(0x635DD420, 0x635DD430)
        mu.reg_write(UC_ARM_REG_SP, 0x2000E000)
        mu.reg_write(UC_ARM_REG_LR, stop_va | 1)
        mu.emu_start(0x635E0C3C | 1, stop_va, count=300)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0xFFFFFC01)
        self.assertEqual(len(visited), 18)


class LiveS9RS1BandUipcVpoolV17UpgradesTests(unittest.TestCase):
    """Live 10-binary Unicorn cold-replay verification of all 143 s1-band-upgrades-5.jsonl contracts."""

    def test_live_all_143_s1_band_v17_upgrades(self) -> None:
        found = _find_tar_and_db()
        if found is None:
            self.skipTest("Local extracted firmware / avcam_map.sqlite not present")
        tar_root, db_path = found

        harness = S1HarnessV17(tar_root)
        self.assertEqual(
            hashlib.sha256(harness.img).hexdigest(),
            "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e",
        )
        # Confirm live osal_valloc_msg_wait allocates in [0x00300000, 0x00500000) when UIPC mode is True
        harness.set_uipc_mode(True)
        harness.mu.mem_write(0x20010000, struct.pack("<I", 0))
        rv_alloc = harness._call_arm(0x63B1CE9C | 1, 0x20010000, 0x40, 0, 0)
        self.assertEqual(rv_alloc, 1)
        msg_va = struct.unpack("<I", harness.mu.mem_read(0x20010000, 4))[0]
        self.assertGreaterEqual(msg_va, 0x00300000)
        self.assertLess(msg_va, 0x00500000)
        harness.set_uipc_mode(False)

        md_strict = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md_strict.detail = True

        rows = leaf_specs.read_ledger(S1_UPGRADES_5_LEDGER)
        self.assertEqual(len(rows), 143)
        for rec in rows:
            self.assertTrue(harness.verify_spec_record_v17(rec, md_strict), f"Verification failed on {rec['va']}")


if __name__ == "__main__":
    unittest.main()
