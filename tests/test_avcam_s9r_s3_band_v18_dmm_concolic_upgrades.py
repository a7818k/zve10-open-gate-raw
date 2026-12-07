"""Verification tests for E5016: Shard 9R Slot-3 VA-band dmm.ko ring/sync-queue linkage, 5-level ptr chains, and 6-deep greedy concolic upgrades (162 contracts)."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import struct
import unittest
from unittest import mock

import capstone.arm as cs_arm
from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, UC_PROT_ALL, Uc, UcError
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_SP

from tests.test_avcam_s9r_s3_band_v15_exif_ifd_upgrades import (
    AVCAM_NEG1_BX,
    AVCAM_SHA256,
    BASE,
    P_NZ_OBJ,
    SLOT3_BAND_MAX,
    SLOT3_BAND_MIN,
    _ReplayHarnessE5015,
    _find_tar_and_db,
)
from tools.research import avcam_dashboard as dashboard
from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v3_specs as lv3
from tools.research import avcam_linked_v6_specs as lv6
from tools.research import avcam_s9r_tag_v3_specs as tv3

REPO_ROOT = Path(__file__).resolve().parent.parent
MAP_DIR = REPO_ROOT / "docs" / "avcam-map"
UP3_LEDGER = MAP_DIR / "s3-band-upgrades-3.jsonl"
EVIDENCE_PATH = REPO_ROOT / "docs" / "evidence" / "5016-avcam-9r-s3-band-v18-dmm-concolic-upgrades.md"

# Verbatim 48-byte dmm.ko 0x00910041 sync-message query at 0x639544a8..0x639544d8 from av-cam.bin (90d515cf...):
VERBATIM_DMM_QUERY_0X639544A8_HEX = (
    "10b528248ab000212246684664f162e90648694644f22b1200230094cde9062388f4aaff00b905980ab010bd41009100"
)


def _decode_local_cfg_v18(
    raw_img: bytes,
    md: Cs,
    entry_va: int,
    end_va: int,
    base: int = BASE,
    max_insns: int = 1024,
) -> tuple[set[int], list[tuple[int, int]], list[int], list[int], int] | None:
    seen: dict[int, object] = {}
    req_edges: list[tuple[int, int]] = []
    branch_sites = 0
    callees: set[int] = set()
    cmp_imms: set[int] = set()
    has_return = False
    queue = [entry_va]
    while queue:
        pc = queue.pop()
        if pc in seen or (pc & 1) or not (entry_va <= pc < end_va):
            continue
        if len(seen) >= max_insns:
            return None
        off = pc - base
        if off < 0 or off >= len(raw_img) - 1:
            return None
        dec = list(md.disasm(raw_img[off : min(len(raw_img), off + 4)], pc, count=1))
        if not dec:
            return None
        ins = dec[0]
        for half in range(ins.address, ins.address + ins.size, 2):
            if half != ins.address and half in seen:
                return None
        seen[ins.address] = ins
        nm = ins.insn_name()
        if nm in ("svc", "udf", "bkpt", "mrc", "mcr", "mrs", "msr"):
            return None
        cond = (ins.cc or cs_arm.ARM_CC_AL) != cs_arm.ARM_CC_AL and nm != "it"
        imm = next((op.imm & 0xFFFFFFFF for op in ins.operands if op.type == cs_arm.ARM_OP_IMM), None)
        ft = True
        nxt_pc = ins.address + ins.size
        if nm in ("bl", "blx") and imm is not None:
            callees.add(imm)
        elif nm in ("b", "cbz", "cbnz") and imm is not None:
            if cond or nm in ("cbz", "cbnz"):
                if not (entry_va <= imm < end_va and entry_va <= nxt_pc < end_va):
                    return None
                branch_sites += 1
                req_edges.append((ins.address, imm))
                req_edges.append((ins.address, nxt_pc))
                queue.append(imm)
                queue.append(nxt_pc)
                ft = False
            else:
                if entry_va <= imm < end_va:
                    queue.append(imm)
                else:
                    callees.add(imm)
                    has_return = True
                ft = False
        elif nm in ("tbb", "tbh"):
            if not ins.op_str.startswith("[pc,") or cond:
                return None
            w = 2 if nm == "tbh" else 1
            tva, lim, cur = ins.address + 4, end_va, ins.address + 4
            arms = []
            while cur + w <= lim and (cur - tva) // w < 128:
                val = int.from_bytes(raw_img[cur - base : cur - base + w], "little")
                if val == 0:
                    break
                apc = (ins.address + 4 + 2 * val) & 0xFFFFFFFF
                if not (entry_va <= apc < end_va):
                    return None
                if apc > tva:
                    lim = min(lim, apc)
                if cur < lim:
                    arms.append(apc)
                cur += w
            if not arms:
                return None
            branch_sites += 1
            for apc in arms:
                if (ins.address, apc) not in req_edges:
                    req_edges.append((ins.address, apc))
                queue.append(apc)
            ft = False
        elif nm == "bx":
            has_return = True
            ft = cond
        elif nm in ("pop", "ldm") and "pc" in ins.op_str:
            has_return = True
            ft = cond
        elif nm == "ldr" and ins.operands and ins.operands[0].type == cs_arm.ARM_OP_REG and ins.operands[0].reg == cs_arm.ARM_REG_PC:
            return None
        if ft:
            if nxt_pc >= end_va:
                return None
            queue.append(nxt_pc)
    if not seen or not has_return:
        return None
    return set(seen), req_edges, sorted(callees), sorted(cmp_imms), branch_sites


class _ReplayHarnessE5016(_ReplayHarnessE5015):
    """Cold verification VM supporting both V17 and V18 (dmm.ko + k_osal_init @ 0x380000 + 5-level ptr_low4) specs."""

    def __init__(self, tar_root: Path) -> None:
        super().__init__(tar_root)
        self.ptr_low4 = lv3.v2._pack_ptr_page(0x00044000, 0x8000)
        lvl4_page = lv3.v2._pack_ptr_page(0x00054000, 0x8000)
        lvl5_page = struct.pack("<I", 0x00010001) * 0x2000
        self.mu.mem_write(0x00040000, lvl4_page)
        self.mu.mem_write(0x00050000, lvl5_page)
        for pgo in range(0, 0x8000, 0x1000):
            self.tracked_boot_pages[0x00040000 + pgo] = lvl4_page[pgo : pgo + 0x1000]
            self.tracked_boot_pages[0x00050000 + pgo] = lvl5_page[pgo : pgo + 0x1000]

        # Save V17 snapshots before V18 dmm/k_osal_init baking so both V17 and V18 rows replay identically
        self.v17_mod_s1 = self.mod_snap_s1
        self.v17_low_s1 = self.low_ram_snap_s1
        self.v17_km_s1 = self.km_boot_s1

        self.set_uipc_mode(True)
        self.uipc_reg = 0x00380000
        self._call_arm(self.uipc_fns["k_osal_init"])
        self.uipc_reg = 0x00300000
        self._call_arm(self.uipc_fns["osal_reg_sync_msg_queue_cb"], 0x00910042, self.priv + 0x73000, self.avcam_ret0_cb, 1)
        self.dmm_ring_hdr = struct.pack("<4I", 0x009E1000, 0, 64, 0)
        self.mu.mem_write(0x0090EF38, self.dmm_ring_hdr)
        self.tracked_boot_pages[0x0090E000] = bytes(self.mu.mem_read(0x0090E000, 0x1000))
        self.v18_mod_s1 = bytes(self.mu.mem_read(0x00100000, len(self.mod_snap_s1)))
        self.v18_low_s1 = bytes(self.mu.mem_read(0x00200000, len(self.low_ram_snap_s1)))
        self.v18_km_s1 = self.kmalloc_cur[0]
        self.set_uipc_mode(False)
        self.dirty_pages.clear()
        self.dirty_rw.clear()

    def run_spec_e5016(self, entry_va: int, spec: dict, tpcs: list[int], is_v18: bool) -> int | None:
        if is_v18:
            self.mod_snap_s1 = self.v18_mod_s1
            self.low_ram_snap_s1 = self.v18_low_s1
            self.km_boot_s1 = self.v18_km_s1
        else:
            self.mod_snap_s1 = self.v17_mod_s1
            self.low_ram_snap_s1 = self.v17_low_s1
            self.km_boot_s1 = self.v17_km_s1

        uipc = bool(spec["uipc"])
        q_ids = spec["q_ids"]
        eff_qcb = spec["q_cb"]
        self.set_uipc_mode(uipc)
        self._install_static_arenas(use_static_ifd=True)
        if is_v18:
            self.mu.mem_write(0x0090EF38, self.dmm_ring_hdr)
        self.dirty_pages.clear()
        self.dirty_rw.clear()

        if uipc and q_ids and eff_qcb:
            if is_v18:
                cb = (
                    self.avcam_ret1_cb if eff_qcb == "ret1"
                    else AVCAM_NEG1_BX if eff_qcb == "neg1"
                    else self.avcam_ret0_cb
                )
                ret_flag = 0 if eff_qcb == "ret0" else (2 if eff_qcb == "neg1" else 1)
                for idx_q, q in enumerate(q_ids[:12]):
                    try:
                        self._call_arm(self.uipc_fns["osal_reg_msg_queue_cb"], q, cb, 0, 0)
                    except UcError:
                        pass
                    try:
                        self._call_arm(self.uipc_fns["osal_reg_sync_msg_queue_cb"], q, self.priv + 0x74000 + 8 * idx_q, cb, ret_flag)
                    except UcError:
                        pass
                    try:
                        self._call_arm(self.uipc_fns["osal_sig_sem"], q)
                    except UcError:
                        pass
            else:
                cb = self.avcam_ret1_cb if eff_qcb == "ret1" else self.avcam_ret0_cb
                self._reg_both_queues(q_ids, cb)
                for q in q_ids[:4]:
                    try:
                        self._call_arm(self.uipc_fns["osal_sig_sem"], q)
                    except UcError:
                        pass

        lf_kind = spec["lf"]
        lf = (
            self.one_low4 if lf_kind == "one"
            else self.u16_ones_low4 if lf_kind == "u16"
            else self.bytes1_low4 if lf_kind == "b1"
            else self.ptr_low4 if lf_kind == "ptr"
            else self.zero_low4
        )
        extra_bp = [(a, rsz, v) for a, rsz, v in spec["bp"]]
        pbss_mode = spec["pbss"]
        use_v8_pbss = pbss_mode == "p3"
        if pbss_mode == "pnz":
            for ba in spec["zb"]:
                extra_bp.append((ba, 4, P_NZ_OBJ))
        elif pbss_mode == "ones":
            for ba in spec["zb"]:
                extra_bp.append((ba, 4, 0x01010101))

        return self._run_v9(
            entry_va,
            spec["vt"],
            tuple(spec["regs"]),
            lf,
            use_v8_pbss,
            bool(spec["trc"]),
            list(spec["zb"]) if use_v8_pbss else [],
            extra_bp,
            tpcs,
            zero_structs=bool(spec["zs"]),
            ops_mode=int(spec.get("ops", 0)),
            ios_mode=bool(spec.get("ios", False)),
            pool_on=bool(spec.get("pl", False)),
            step_cap=26_000,
        )


class OfflineS9RS3BandV18DmmConcolicTests(unittest.TestCase):
    """Offline CI checks for s3-band-upgrades-3.jsonl and verbatim 0x639544a8 dmm query."""

    def test_ledger_is_sorted_disjoint_and_shard_synced(self) -> None:
        self.assertTrue(UP3_LEDGER.is_file())
        self.assertTrue(EVIDENCE_PATH.is_file())

        shards = dashboard.load_shards(MAP_DIR)
        dashboard.validate(shards, dashboard.load_denominators(MAP_DIR))
        fn = shards["9R"]["functions"]
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], fn["total"])
        self.assertTrue(any("E5016" in n for n in shards["9R"]["notes"]))

        up3_rows = leaf_specs.read_ledger(UP3_LEDGER)
        self.assertEqual(len(up3_rows), 162)

        up3_vas = [int(r["va"], 16) for r in up3_rows]
        self.assertEqual(up3_vas, sorted(set(up3_vas)))
        self.assertTrue(all(SLOT3_BAND_MIN <= v < SLOT3_BAND_MAX for v in up3_vas))

        prior_dec_vas: set[int] = set()
        for p in sorted(MAP_DIR.glob("*functions*.jsonl")):
            for rec in leaf_specs.read_ledger(p):
                st = rec.get("state") or ("DECOMPILED" if "decompiled" in p.name else "SPEC_READY")
                if st == "DECOMPILED":
                    prior_dec_vas.add(int(rec["va"], 16))
        self.assertTrue(set(up3_vas).issubset(prior_dec_vas))

        other_up_vas: set[int] = set()
        for p in sorted(MAP_DIR.glob("*upgrades*.jsonl")):
            if p.name == UP3_LEDGER.name:
                continue
            for rec in leaf_specs.read_ledger(p):
                other_up_vas.add(int(rec["va"], 16))
        self.assertEqual(set(up3_vas) & other_up_vas, set())

    def test_verbatim_dmm_query_0x639544a8_both_branches_in_unicorn(self) -> None:
        blob = bytes.fromhex(VERBATIM_DMM_QUERY_0X639544A8_HEX)
        self.assertEqual(len(blob), 48)
        insns = list(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(blob[:44], 0x639544A8))
        self.assertEqual(insns[0].mnemonic, "push")

        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        for pg in (0x635DD000, 0x63954000, 0x63AB8000, 0x71000000):
            mu.mem_map(pg, 0x2000, UC_PROT_ALL)
        mu.mem_write(0x639544A8, blob)
        # ARM memset stub at 0x63ab877c (bx lr) since blx #0x63ab877c switches to ARM:
        mu.mem_write(0x63AB877C, struct.pack("<I", 0xE12FFF1E))

        # Case 1: 0x635dd420 writes 0x12345678 to [r1 + 0x14] and returns 0 -> 0x639544a8 returns 0x12345678
        mu.mem_write(0x635DD420, bytes.fromhex("014848610020704778563412"))
        mu.reg_write(UC_ARM_REG_SP, 0x71001F00)
        mu.reg_write(UC_ARM_REG_LR, 0x63954500 | 1)
        mu.emu_start(0x639544A8 | 1, 0x63954500, count=64)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0x12345678)

        # Case 2: 0x635dd420 returns error 0xFFFFFFFD -> cbnz branch skips [sp+0x14] load and returns 0xFFFFFFFD
        mu.mem_write(0x635DD420, bytes.fromhex("6ff002007047"))
        mu.ctl_remove_cache(0x635DD000, 0x635DE000)
        mu.reg_write(UC_ARM_REG_SP, 0x71001F00)
        mu.reg_write(UC_ARM_REG_LR, 0x63954500 | 1)
        mu.emu_start(0x639544A8 | 1, 0x63954500, count=64)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0xFFFFFFFD)

    def test_live_suite_skips_cleanly_without_firmware(self) -> None:
        with mock.patch.dict(os.environ, {"AVCAM_BIN": "__missing__"}):
            self.assertIsNone(_find_tar_and_db())
            with self.assertRaises(unittest.SkipTest):
                LiveS9RS3BandV18DmmConcolicTests.setUpClass()


class LiveS9RS3BandV18DmmConcolicTests(unittest.TestCase):
    """Live cold re-verification of all 162 SPEC_READY E5016 contracts."""

    harness: _ReplayHarnessE5016 | None = None
    index: leaf_specs.Index | None = None
    book: lv3.WitnessBookV3 | None = None

    @classmethod
    def setUpClass(cls) -> None:
        found = _find_tar_and_db()
        if found is None:
            raise unittest.SkipTest("Local ILCE-6400 firmware or avcam_map.sqlite not present")
        tar_root, db_path = found
        cls.harness = _ReplayHarnessE5016(tar_root)
        cls.index = leaf_specs.Index(db_path)
        cls.book = lv3.WitnessBookV3(cls.harness.img, cls.index, db_path, REPO_ROOT)

    def test_re_verify_all_162_spec_ready_e5016_contracts(self) -> None:
        assert self.harness is not None and self.index is not None and self.book is not None
        h = self.harness
        self.assertEqual(hashlib.sha256(h.img).hexdigest(), AVCAM_SHA256)

        up3_rows = leaf_specs.read_ledger(UP3_LEDGER)
        self.assertEqual(len(up3_rows), 162)

        for row in up3_rows:
            va = int(row["va"], 16)
            sz, _reg, orig = self.index.rows[va]
            raw = h.img[va - BASE : va - BASE + sz]
            self.assertEqual(hashlib.sha256(raw).hexdigest(), row["body_sha256"], row["va"])

            entry_va = int(row.get("entry_va", row["va"]), 16)
            decode_end_va = int(row["decode_end_va"], 16)
            res = lv6.resolve_and_decode_v6(self.book, va, sz, orig)
            if res is not None and res[2] is not None and decode_end_va == va + sz:
                local_pcs, req_raw, *_ = res[2]
            else:
                cfg_ext = _decode_local_cfg_v18(h.img, self.book.md_strict, entry_va, decode_end_va)
                self.assertIsNotNone(cfg_ext, row["va"])
                assert cfg_ext is not None
                local_pcs, req_raw, *_ = cfg_ext

            dead = tv3.find_unsatisfiable_partition_edges(h.img, self.book.md_strict, local_pcs, req_raw)
            req_set = {e for e in req_raw if e not in dead}
            end_bound = max(decode_end_va, max(local_pcs) + 4)
            is_v18 = "s3_band_v18_dmm_concolic" in row["roles"]

            v_tpcs: list[int] = []
            vhk = h.mu.hook_add(
                UC_HOOK_CODE,
                lambda _u, a, _s, _d, lp=local_pcs: v_tpcs.append(a) if a in lp else None,
                begin=entry_va,
                end=end_bound,
            )
            vis: set[int] = set()
            edg: set[tuple[int, int]] = set()
            rets: list[str] = []
            try:
                for sp in row["winning_specs"]:
                    rv = h.run_spec_e5016(entry_va, sp, v_tpcs, is_v18=is_v18)
                    self.assertIsNotNone(rv, f"Failed spec on {row['va']}")
                    assert rv is not None
                    rets.append(f"0x{rv:08x}")
                    vis.update(v_tpcs)
                    edg.update(set(zip(v_tpcs, v_tpcs[1:])) & req_set)
            finally:
                h.mu.hook_del(vhk)

            self.assertEqual(vis, local_pcs, f"Incomplete insns on {row['va']}")
            self.assertTrue(req_set.issubset(edg), f"Missing edges on {row['va']}")
            self.assertEqual(rets, row["sample_returns"], f"Return mismatch on {row['va']}")


if __name__ == "__main__":
    unittest.main()
