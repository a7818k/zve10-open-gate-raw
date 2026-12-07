"""Verification tests for E6021: Shard 9R Slot-4 VA-band v12 sub-object/lane-exact upgrades & UNMAPPED lv6 closure."""
from __future__ import annotations

from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import struct
import unittest

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UcError
from unicorn.arm_const import (
    UC_ARM_REG_C13_C0_3,
    UC_ARM_REG_CPSR,
    UC_ARM_REG_FPSCR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
)

from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v3_specs as lv3
from tools.research import avcam_linked_v4_specs as lv4
from tools.research import avcam_linked_v5_specs as lv5
from tools.research import avcam_linked_v6_specs as lv6
from tools.research import avcam_linked_v7_specs as lv7
from tools.research import avcam_s9r_tag_v3_specs as tv3

REPO_ROOT = Path(__file__).resolve().parents[1]
LEDGER_PATH = REPO_ROOT / "docs/avcam-map/s4-band-functions-3.jsonl"
SHARD_PATH = REPO_ROOT / "docs/avcam-map/shards/S9R_residue.json"
AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"

BASE = lv7.BASE
CODE_END = lv7.CODE_END
POLY_VT_BX = 0x00060010
POLY_VT_RET0 = 0x00060810
TINFO_CLASS = 0x644E5CE8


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


def _pack_width(val: int, rsz: int) -> bytes:
    if rsz == 1:
        return struct.pack("<B", val & 0xFF)
    if rsz == 2:
        return struct.pack("<H", val & 0xFFFF)
    return struct.pack("<I", val & 0xFFFFFFFF)


def _extract_rich_constants_v12(img: bytes, md, local_pcs: set[int]) -> list[int]:
    vals = list(tv3.extract_all_cmp_imms(img, md, local_pcs))
    raw_imms = [v for v in vals if 0 < v < 0x10000]
    for pc in sorted(local_pcs):
        dl = list(md.disasm(img[pc - BASE : pc - BASE + 4], pc, count=1))
        if not dl:
            continue
        ins = dl[0]
        if ins.mnemonic in ("ldr", "ldr.w") and "[pc," in ins.op_str and len(ins.operands) >= 2:
            disp = ins.operands[1].mem.disp
            lva = ((ins.address + 4) & ~3) + disp
            if BASE <= lva <= len(img) + BASE - 4:
                w = struct.unpack_from("<I", img, lva - BASE)[0]
                if not (BASE <= (w & ~1) < 0x65000000) and w not in vals and len(vals) < 30:
                    vals.append(w)
                    if 0 < w < 0x10000:
                        raw_imms.append(w)
    for i, a in enumerate(raw_imms[:8]):
        for b in raw_imms[i + 1 : 8]:
            for s in ((a + b) & 0xFFFFFFFF, (a | b) & 0xFFFFFFFF):
                if s not in vals and len(vals) < 36:
                    vals.append(s)
        if (a & (a - 1)) == 0 and a > 0:
            bit_idx = a.bit_length() - 1
            if bit_idx not in vals and len(vals) < 38:
                vals.append(bit_idx)
    return vals


class _MiniHarnessV12(lv7.LinkedHarnessV7):
    """Self-contained live verification VM matching S4HarnessV12."""

    def __init__(self, tar_root: Path) -> None:
        super().__init__(tar_root)
        mapped = {b for b, _e, _p in self.mu.mem_regions()}
        if 0x70000000 not in mapped:
            self.mu.mem_map(0x70000000, 0x10000000)

        def _on_mmio7_write(_u, _acc, addr: int, size: int, _val: int, _d: object) -> None:
            lo = addr & ~0xFFF
            hi = ((addr + max(size, 1) - 1) & ~0xFFF) + 0x1000
            for pg in range(lo, hi, 0x1000):
                self.dirty_pages.add(pg)

        self.mu.hook_add(UC_HOOK_MEM_WRITE, _on_mmio7_write, begin=0x70000000, end=0x7FFFFFFF)

        for pool_hdr, arena_va in ((0x644071A8, 0x20800000), (0x644089E8, 0x20880000)):
            self.mu.reg_write(UC_ARM_REG_R0, pool_hdr)
            self.mu.reg_write(UC_ARM_REG_R1, arena_va)
            self.mu.reg_write(UC_ARM_REG_R2, 0x80000)
            self.mu.reg_write(UC_ARM_REG_SP, self.sp_init)
            self.mu.reg_write(UC_ARM_REG_LR, self.ret_base | 1)
            try:
                self.mu.emu_start(0x63BCACEC | 1, self.ret_base, count=100_000)
            except UcError:
                pass

        rw_len = len(self.rw_snap)
        self.rw_snap = bytes(self.mu.mem_read(CODE_END, rw_len))
        self.mu.mem_write(CODE_END | 0x80000000, self.rw_snap)
        for pg in range(0x20800000, 0x20900000, 0x1000):
            data = bytes(self.mu.mem_read(pg, 0x1000))
            if data != self.zero_page:
                self.tracked_boot_pages[pg] = data
        self.dirty_pages.clear()
        self.dirty_exec_pages.clear()

        ita_prefix = struct.pack("<4I", 0, 0, TINFO_CLASS, 0)
        self.vt_bx_full = ita_prefix + struct.pack("<I", tv3.AVCAM_BX_LR) * 256
        self.vt_ret0_full = ita_prefix + struct.pack("<I", tv3.AVCAM_RET0_BX) * 256
        self.zero_struct_blob = b"\x00" * 0x80
        self.watch_uipc_all = set(self.uipc_watch_pcs)

    def restore_guest_dirty_fast(self) -> None:
        for pg in self.dirty_pages:
            if (CODE_END | 0x80000000) <= pg < 0xE4A00000:
                off = (pg & 0x7FFFFFFF) - CODE_END
                self.mu.mem_write(pg, self.rw_snap[off : off + 0x1000])
            else:
                self.mu.mem_write(pg, self.tracked_boot_pages.get(pg, self.zero_page))
        self.dirty_pages.clear()
        for pg in self.dirty_exec_pages:
            self.mu.ctl_remove_cache(pg, pg + 0x1000)
        self.dirty_exec_pages.clear()
        self.kmalloc_cur[0] = self.km_boot

    def run_v12_sample(self, md, entry_va: int, end_va: int, witness: dict, local_pcs: set[int], req_edges_raw: list[tuple[int, int]], cmp_imms_base: list[int]) -> tuple[str, int]:
        self.set_uipc_mode(False)
        self.reset_for_fn()
        dead = tv3.find_unsatisfiable_partition_edges(self.img, md, local_pcs, req_edges_raw)
        req_edges = [e for e in req_edges_raw if e not in dead]
        end_bound = max(end_va, max(local_pcs) + 4)
        own_vptr = lv4.resolve_vptr_v4(self.img, witness)
        p0, p1, p2, p3 = self.p0, self.p1, self.p2, self.p3
        zero_bss: list[int] = []
        own_reads: list[tuple[int, int]] = []
        seen_ids: list[int] = []

        def on_mr(u, _acc, addr: int, rsz: int, _v: int, _d: object) -> None:
            if rsz not in (1, 2, 4):
                return
            pc_mr = u.reg_read(UC_ARM_REG_PC)
            is_own = entry_va <= pc_mr < end_bound
            if not is_own and lv5._in_logger(pc_mr):
                return
            a4 = addr & ~3
            if CODE_END <= addr <= 0x64FFFFC0:
                w = struct.unpack("<I", u.mem_read(a4, 4))[0]
                if w == 0 and a4 not in zero_bss and len(zero_bss) < 28:
                    zero_bss.append(a4)
                if not (BASE <= (w & ~1) < CODE_END) and (addr, rsz) not in own_reads and len(own_reads) < 48:
                    own_reads.append((addr, rsz))
            elif 0x00010000 <= addr < 0x0005E000 or 0x20000000 <= addr < 0x20090000 or 0x70000000 <= addr < 0x80000000 or 0xF0000000 <= addr < 0xFF000000:
                if (addr, rsz) not in own_reads and len(own_reads) < 48:
                    own_reads.append((addr, rsz))

        def on_q(u, a: int, _s: int, _d: object) -> None:
            if a in self.watch_uipc_all and len(seen_ids) < 16:
                qv = u.reg_read(UC_ARM_REG_R0)
                if 0 < (qv & 0xFFFF) < 0x8000 and qv not in seen_ids:
                    seen_ids.append(qv)

        def exec_one(vt: int | None, regs: tuple[int, int, int, int], lf: bytes, pbss: bool, trc: bool, zs: bool, bp: list[tuple[int, int, int]], tpcs: list[int]) -> int | None:
            self.restore_guest_dirty_fast()
            self.stub_hits.clear()
            self.unhandled_ext_hits.clear()
            tpcs.clear()
            self._prepare_scratch(vt, regs[0], lf)
            if vt in (POLY_VT_BX, POLY_VT_RET0):
                self.mu.mem_write(POLY_VT_BX - 16, self.vt_bx_full)
                self.mu.mem_write(POLY_VT_RET0 - 16, self.vt_ret0_full)
            if zs:
                for b in (p0, p1, p2, p3):
                    self.mu.mem_write(b, self.zero_struct_blob)
            if vt is not None and not zs:
                vb = struct.pack("<I", vt)
                for b in (p0, p1, p2, p3, self.lvl1, self.low_lvl1, self.low_lvl2):
                    self.mu.mem_write(b, vb)
            saved: list[tuple[int, bytes]] = []
            if trc:
                self.mu.mem_write(lv5.LIROSEQ_TRACE_VA, self.trace_ones)
            if pbss:
                for ba in zero_bss:
                    saved.append((ba, bytes(self.mu.mem_read(ba, 4))))
                    self.mu.mem_write(ba, struct.pack("<I", p3))
            for ma, rsz, mv in bp:
                saved.append((ma, bytes(self.mu.mem_read(ma, rsz))))
                self.mu.mem_write(ma, _pack_width(mv, rsz))
            for cs_r in lv3.v2.CALLEE_SAVED_REGS:
                self.mu.reg_write(cs_r, 0x55AA0000 | cs_r)
            self.mu.reg_write(UC_ARM_REG_C13_C0_3, self.threads)
            self.mu.reg_write(UC_ARM_REG_CPSR, 0x13)
            self.mu.reg_write(UC_ARM_REG_FPSCR, 0)
            self.mu.reg_write(UC_ARM_REG_R12, 0)
            for dr in lv3.VFP_D_REGS:
                self.mu.reg_write(dr, 0)
            for reg_id, rv_in in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), regs):
                self.mu.reg_write(reg_id, rv_in & 0xFFFFFFFF)
            self.mu.reg_write(UC_ARM_REG_SP, self.sp_init)
            self.mu.reg_write(UC_ARM_REG_LR, self.ret_base | 1)
            ok = True
            try:
                self.mu.emu_start(entry_va | 1, self.ret_base, count=35_000)
            except UcError:
                ok = False
            for ma, orig_m in reversed(saved):
                self.mu.mem_write(ma, orig_m)
            if trc:
                self.mu.mem_write(lv5.LIROSEQ_TRACE_VA, self.trace_orig)
            if not ok or self.mu.reg_read(UC_ARM_REG_PC) != self.ret_base or self.mu.reg_read(UC_ARM_REG_SP) != self.sp_init or self.stub_hits or self.unhandled_ext_hits:
                return None
            return self.mu.reg_read(UC_ARM_REG_R0)

        hm = self.mu.hook_add(UC_HOOK_MEM_READ, on_mr)
        hq = self.mu.hook_add(UC_HOOK_CODE, on_q, begin=0x00100000, end=0x00108000)
        tpcs: list[int] = []
        hk = self.mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: tpcs.append(a) if a in local_pcs else None, begin=entry_va, end=end_bound)
        clean_vis: set[int] = set()
        clean_edg: set[tuple[int, int]] = set()
        clean_cnt = 0
        frontier_seeds: list[tuple[int, int | None, bool, tuple[int, int, int, int], bytes, bool, bool, bool, list[tuple[int, int, int]]]] = []
        vals = list(dict.fromkeys([*cmp_imms_base, *_extract_rich_constants_v12(self.img, md, local_pcs), 0, 1, 2, 3, 4, 0xFF, 0xFFFF, 0xFFFFFFFF]))
        vals_mem = [*vals[:16], self.avcam_ret0_cb, self.avcam_ret1_cb]
        vts = [own_vptr] if own_vptr is not None else [None, POLY_VT_BX, POLY_VT_RET0]
        if own_vptr is not None and own_vptr not in (POLY_VT_BX, POLY_VT_RET0):
            vts.extend([POLY_VT_BX, POLY_VT_RET0])

        def rec(vt: int | None, init_m: bool, regs: tuple[int, int, int, int], lf: bytes, pbss: bool, trc: bool, zs: bool, bp: list[tuple[int, int, int]]) -> bool:
            nonlocal clean_cnt
            if exec_one(vt, regs, lf, pbss, trc, zs, bp, tpcs) is None:
                return False
            pv, pe = len(clean_vis), len(clean_edg)
            clean_cnt += 1
            clean_vis.update(tpcs)
            clean_edg.update(zip(tpcs, tpcs[1:]))
            if (len(clean_vis) > pv or len(clean_edg) > pe) and len(frontier_seeds) < 8:
                frontier_seeds.append((len(set(tpcs)), vt, init_m, regs, lf, pbss, trc, zs, bp))
            return clean_cnt >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges)

        cli_one = [(p1 + 4, 4, p1 + 0x40), (p1 + 8, 4, p1 + 0x40), (p1 + 12, 4, p1 + 0x40), (p1 + 0x40, 4, 0x00000031)]
        try:
            exec_one(own_vptr, (p0, p1, p2, p3), self.zero_low4, False, False, False, [], [])
            exec_one(own_vptr, (0, p1, p2, p3), self.zero_low4, False, False, False, [], [])
            self.set_uipc_mode(True)
            exec_one(POLY_VT_BX, (p0, p1, p2, p3), self.zero_low4, True, True, False, [], [])
            exec_one(POLY_VT_RET0, (p0, p1, p2, p3), self.one_low4, True, True, False, [], [])
            for vt in vts:
                self.set_uipc_mode(False)
                for regs, lf, pbss, trc, zs, bp0 in [
                    ((p0, p1, p2, p3), self.zero_low4, False, False, False, []),
                    ((p0, p1, p2, p3), self.zero_low4, True, False, False, []),
                    ((p0, p1, p2, p3), self.one_low4, True, True, False, []),
                    ((p0, p1, p2, p3), self.zero_low4, False, False, True, []),
                    ((p0, p1, p2, p3), self.zero_low4, False, True, True, [(p1, 4, 3), (p1 + 4, 4, 0)]),
                    ((p0, p1, p2, p3), self.zero_low4, False, True, True, [(p1, 4, 3), (p1 + 4, 4, self.avcam_ret0_cb)]),
                    ((0, p1, p2, p3), self.zero_low4, False, False, False, []),
                    ((p0, 0, p2, p3), self.zero_low4, False, False, False, []),
                    ((p0, p1, 0, p3), self.zero_low4, False, False, False, []),
                    ((p0, p1, p2, 0), self.zero_low4, False, False, False, []),
                    ((0, 0, 0, 0), self.zero_low4, False, False, False, []),
                    ((1, 1, 1, 1), self.one_low4, True, True, False, []),
                    ((3, p1, p2, p3), self.zero_low4, False, True, False, cli_one),
                ]:
                    if rec(vt, False, regs, lf, pbss, trc, zs, bp0):
                        return "SPEC_READY", len(clean_vis)
                best = max(frontier_seeds, key=lambda x: x[0]) if frontier_seeds else None
                b_regs = best[3] if best else (p0, p1, p2, p3)
                b_pbss = best[5] if best else False
                b_zs = best[7] if best else False
                self.set_uipc_mode(True)
                for lf, pbss, trc in [(self.zero_low4, False, False), (self.zero_low4, True, True), (self.one_low4, b_pbss, True)]:
                    if rec(vt, True, b_regs, lf, pbss, trc, b_zs, []):
                        return "SPEC_READY", len(clean_vis)
                if seen_ids:
                    self._register_observed_queues(list(seen_ids), self.avcam_ret0_cb)
                bp_grad = [(a, rsz, 0xFF if rsz == 1 else (0xFFFF - i if rsz == 2 else 0x100 + i)) for i, (a, rsz) in enumerate(own_reads[:26])]
                for regs, lf, bp in [
                    (b_regs, self.zero_low4, []),
                    (b_regs, self.one_low4, []),
                    (b_regs, self.zero_low4, [(a, rsz, 1) for a, rsz in own_reads[:26]]),
                    (b_regs, self.zero_low4, bp_grad),
                    ((b_regs[0], p1, p1, b_regs[3]), self.zero_low4, []),
                    ((b_regs[0], b_regs[1], p2, p2), self.zero_low4, []),
                    *[((v, b_regs[1], b_regs[2], b_regs[3]), self.zero_low4, []) for v in vals[:18]],
                    *[((b_regs[0], v, b_regs[2], b_regs[3]), self.zero_low4, []) for v in vals[:18]],
                    *[((b_regs[0], b_regs[1], v, b_regs[3]), self.zero_low4, []) for v in vals[:18]],
                    *[((b_regs[0], b_regs[1], b_regs[2], v), self.zero_low4, []) for v in vals[:18]],
                    *[(b_regs, self.zero_low4, [(a, rsz, v)]) for a, rsz in own_reads[:28] for v in vals_mem[:10]],
                ]:
                    if rec(vt, True, regs, lf, b_pbss, True, b_zs, bp):
                        return "SPEC_READY", len(clean_vis)
            for _sc, s_vt, s_init, s_regs, s_lf, s_pbss, s_trc, s_zs, s_bp in sorted(frontier_seeds, key=lambda x: x[0], reverse=True)[:4]:
                self.set_uipc_mode(s_init)
                if s_init and seen_ids:
                    self._register_observed_queues(list(seen_ids), self.avcam_ret0_cb)
                used = {a for a, _, _ in s_bp}
                for a, rsz in own_reads[:18]:
                    if a in used:
                        continue
                    for v in vals_mem[:7]:
                        if rec(s_vt, s_init, s_regs, s_lf, s_pbss, s_trc, s_zs, [*s_bp, (a, rsz, v)]):
                            return "SPEC_READY", len(clean_vis)
        finally:
            self.mu.hook_del(hm)
            self.mu.hook_del(hq)
            self.mu.hook_del(hk)
            self.set_uipc_mode(False)
        return ("SPEC_READY" if (clean_cnt >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges)) else "PARTIAL"), len(clean_vis)


class AvcamS9RS4BandV12UpgradesTests(unittest.TestCase):
    """Offline structural + live 9-binary Unicorn verification for E6021 (s4-band-functions-3.jsonl)."""

    def test_ledger_structure_band_transitions_and_shard_sync(self) -> None:
        self.assertTrue(LEDGER_PATH.is_file(), f"Missing {LEDGER_PATH}")
        rows = [json.loads(line) for line in LEDGER_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(rows), 353)

        trans = Counter((r["from_state"], r["state"]) for r in rows)
        self.assertEqual(trans[("UNMAPPED", "SPEC_READY")], 44)
        self.assertEqual(trans[("UNMAPPED", "DECOMPILED")], 103)
        self.assertEqual(trans[("DECOMPILED", "SPEC_READY")], 206)

        prev_va = -1
        for r in rows:
            va = int(r["va"], 16)
            self.assertGreater(va, prev_va)
            prev_va = va
            self.assertGreaterEqual(va, 0x63AA0000)
            self.assertLess(va, 0x63C40000)
            self.assertEqual(r["shard"], "9R")
            if r["state"] == "SPEC_READY":
                self.assertEqual(r["visited_insns"], r["body_insns"])
                self.assertGreaterEqual(len(r["clean_profiles"]), 2)

        shard = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
        fn = shard["functions"]
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], fn["total"])
        self.assertTrue(any("E6021" in n for n in shard["notes"]))

    def test_live_replay_representative_unmapped_and_upgraded_contracts(self) -> None:
        tar_root, db_path = _find_tar_and_sqlite()
        if tar_root is None or db_path is None:
            self.skipTest("Local ILCE-6400 firmware.tar_unpacked or avcam_map.sqlite not present")

        avcam_bin = tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin"
        self.assertEqual(hashlib.sha256(avcam_bin.read_bytes()).hexdigest(), AVCAM_SHA256)

        harness = _MiniHarnessV12(tar_root)
        index = leaf_specs.Index(db_path)
        book = lv3.WitnessBookV3(harness.img, index, db_path, REPO_ROOT)

        # 1. Verify UNMAPPED -> SPEC_READY highlight rows (incl. 259-insn 0x63ab0b0c & 97-insn 0x63be00fc)
        #    and DECOMPILED -> SPEC_READY highlight rows (0x63bd68c4, 0x63ac8550, 0x63bdc6ac, 0x63ac1c04)
        for va in (0x63AB0B0C, 0x63BE00FC, 0x63BDAEA4, 0x63BD68C4, 0x63AC8550, 0x63BDC6AC, 0x63AC1C04):
            size, _reg, origins = index.rows[va]
            res = lv6.resolve_and_decode_v6(book, va, size, origins)
            self.assertIsNotNone(res)
            entry_va, witness, cfg = res
            self.assertIsNotNone(cfg)
            local_pcs, req_edges, _callees, cmp_imms, _bs = cfg
            grade, vis_cnt = harness.run_v12_sample(
                book.md_strict, entry_va, va + size, witness, local_pcs, req_edges, cmp_imms
            )
            self.assertEqual(grade, "SPEC_READY", f"{va:#010x} did not reach SPEC_READY")
            self.assertEqual(vis_cnt, len(local_pcs))

        # 2. Verify UNMAPPED -> DECOMPILED indirect-switch function 0x63aa8f34 (899 insns)
        sz_sw, _r_sw, orig_sw = index.rows[0x63AA8F34]
        res_sw = lv6.resolve_and_decode_v6(book, 0x63AA8F34, sz_sw, orig_sw)
        self.assertIsNotNone(res_sw)
        self.assertIsNone(res_sw[2])
        ins_sw = list(book.md_strict.disasm(harness.img[0x63AA8F34 - BASE : 0x63AA8F34 - BASE + sz_sw], 0x63AA8F34))
        self.assertEqual(len(ins_sw), 899)


if __name__ == "__main__":
    unittest.main()
