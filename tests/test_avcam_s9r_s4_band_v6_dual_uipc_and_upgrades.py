"""Dual-UIPC (live vpools vs OOM) and 5-level deep-pointer verification of 136 Slot-4 S9R functions (E6014)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import struct
import unittest
from unittest import mock

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, Uc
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
    UC_ARM_REG_R4,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
)

from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v2_specs as lv2
from tools.research import avcam_linked_v3_specs as lv3
from tools.research import avcam_linked_v4_specs as lv4

REPO_ROOT = Path(__file__).resolve().parent.parent
MAP_DIR = REPO_ROOT / "docs" / "avcam-map"
SHARD_9R_PATH = MAP_DIR / "shards" / "S9R_residue.json"
FUNCTIONS_2_PATH = MAP_DIR / "s4-band-functions-2.jsonl"
UPGRADES_3_PATH = MAP_DIR / "s4-band-upgrades-3.jsonl"

# Verbatim 10-byte instruction slice from av-cam.bin (90d515cf...) at VA 0x63b1cec8..0x63b1ced2:
# UIPC allocator 0x63b1ce9c boolean return normalization: rsbs.w r0, r4, #1; it lo; movlo r0, #0; pop {r4, pc}
UIPC_RESULT_NORM_0X63B1CEC8_HEX = "d4f1010038bf002010bd"

KERNEL_LOCK_INIT_EXTS = frozenset(
    set(lv2.ALLOWED_KERNEL_EXTS_V2)
    | {
        "__rt_mutex_init",
        "__mutex_do_init",
        "_mutex_lock",
        "_mutex_unlock",
        "__migrate_disable",
        "__migrate_enable",
        "preempt_schedule",
        "create_proc_entry",
        "proc_mkdir",
        "remove_proc_entry",
        "udif_cdev_register",
        "udif_cdev_unregister",
        "udif_driver_register",
        "udif_driver_unregister",
        "kthread_create_on_node",
        "kthread_bind",
        "osal_create_waitable_thread",
    }
)


def _find_tar_and_db() -> tuple[Path, Path] | None:
    if os.environ.get("AVCAM_BIN") == "__missing__":
        return None
    roots = [
        REPO_ROOT,
        Path(r"C:\Users\scosmiuc\OneDrive - Microsoft\Documents\VSCode Repos\sony-a6400-research"),
    ]
    tar_root = None
    db_path = None
    for r in roots:
        cand_tar = r / "firmware" / "extracted_a6400" / "firmware.tar_unpacked"
        if (cand_tar / "0700_part_image" / "dev" / "nflasha3_unpacked" / "av-cam.bin").is_file():
            tar_root = cand_tar
            break
    for r in roots:
        cand_db = r / "artifacts" / "analysis" / "avcam-map" / "avcam_map.sqlite"
        if cand_db.is_file():
            db_path = cand_db
            break
    if tar_root is None or db_path is None:
        return None
    return tar_root, db_path


def _pack_val(sz: int, val: int) -> bytes:
    if sz == 1:
        return struct.pack("<B", val & 0xFF)
    if sz == 2:
        return struct.pack("<H", val & 0xFFFF)
    return struct.pack("<I", val & 0xFFFFFFFF)


def _decode_any_s4(book: lv3.WitnessBookV3, va: int, size: int):
    res = lv4.resolve_and_decode_v4(book, va, size)
    if res is not None:
        return res
    ins0 = next(book.md_strict.disasm(book.img[va - lv4.BASE : va - lv4.BASE + 4], va), None)
    if ins0 is None or not ins0.mnemonic.startswith("push"):
        return None
    cfg = lv2.decode_local_cfg_v2(book.img, book.md_strict, va, va + size, max_insns=2800)
    if cfg is None or va not in cfg[0]:
        return None
    return va, {"kind": "push-prologue", "mnemonic": ins0.mnemonic}, cfg


def _setup_mode(
    mu: Uc,
    h: lv4.LinkedHarnessV4,
    mode: int,
    zero_8k: bytes,
    vec_8k: bytes,
    seq_8k: bytes,
    tmpl_lvl4: bytes,
    tmpl_lvl5: bytes,
    lf_one: bool,
    r0: int,
    vp: int,
) -> None:
    p0, p1, p2, p3 = h.p0, h.p1, h.p2, h.p3
    if mode == 0:
        for b in (p0, p1, p2, p3):
            mu.mem_write(b - 0x4000, h.tmpl_low1)
        mu.mem_write(h.low_lvl1 - 0x4000, h.tmpl_low2)
        mu.mem_write(h.low_lvl2 - 0x4000, h.tmpl_low3)
        mu.mem_write(h.low_leaf - 0x4000, h.leaf_one if lf_one else h.zero_low_leaf)
    elif mode == 1:
        for b in (p0, p1, p2, p3):
            mu.mem_write(b - 0x4000, zero_8k)
        mu.mem_write(h.low_lvl1 - 0x4000, zero_8k)
        mu.mem_write(h.low_lvl2 - 0x4000, zero_8k)
        mu.mem_write(h.low_leaf - 0x4000, h.zero_low_leaf)
    elif mode == 2:
        for b in (p0, p1, p2, p3):
            mu.mem_write(b - 0x4000, vec_8k)
        mu.mem_write(h.low_lvl1 - 0x4000, zero_8k)
        mu.mem_write(h.low_lvl2 - 0x4000, zero_8k)
        mu.mem_write(h.low_leaf - 0x4000, h.zero_low_leaf)
    elif mode == 3:
        for b in (p0, p1, p2, p3):
            mu.mem_write(b - 0x4000, vec_8k)
        mu.mem_write(h.low_lvl1 - 0x4000, seq_8k)
        mu.mem_write(h.low_lvl2 - 0x4000, seq_8k)
        mu.mem_write(h.low_leaf - 0x4000, h.leaf_one if lf_one else h.zero_low_leaf)
    else:
        for b in (p0, p1, p2, p3):
            mu.mem_write(b - 0x4000, h.tmpl_low1)
        mu.mem_write(h.low_lvl1 - 0x4000, h.tmpl_low2)
        mu.mem_write(h.low_lvl2 - 0x4000, h.tmpl_low3)
        mu.mem_write(h.low_leaf - 0x4000, tmpl_lvl4)
        mu.mem_write(0x00040000, tmpl_lvl5)
        mu.mem_write(0x00050000, h.leaf_one if lf_one else zero_8k)
    if vp:
        if 0x20000000 <= r0 < 0x20100000:
            mu.mem_write(r0, struct.pack("<I", vp))
            if mode in (1, 2, 3):
                mu.mem_write(r0 + 4, struct.pack("<I", h.low_lvl1))
                mu.mem_write(r0 + 8, struct.pack("<I", h.low_lvl1))
        mu.mem_write(h.low_lvl1, struct.pack("<I", vp))


class OfflineS9RS4BandV6DualUipcLedgerTests(unittest.TestCase):
    """Offline CI checks for s4-band-functions-2.jsonl, s4-band-upgrades-3.jsonl, and verbatim 0x63b1cec8 fixture."""

    def test_s4_band_v6_ledgers_valid_sorted_disjoint_and_counted(self) -> None:
        self.assertTrue(FUNCTIONS_2_PATH.is_file())
        self.assertTrue(UPGRADES_3_PATH.is_file())
        f2 = [json.loads(ln) for ln in FUNCTIONS_2_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
        u3 = [json.loads(ln) for ln in UPGRADES_3_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(f2), 24)
        self.assertEqual(sum(1 for r in f2 if r["state"] == "SPEC_READY"), 12)
        self.assertEqual(sum(1 for r in f2 if r["state"] == "DECOMPILED"), 12)
        self.assertEqual(len(u3), 112)

        prior_fn_vas: set[int] = set()
        prior_spec_vas: set[int] = set()
        prior_dec_vas: set[int] = set()
        for p in sorted(MAP_DIR.glob("*.jsonl")):
            if p.name in (FUNCTIONS_2_PATH.name, UPGRADES_3_PATH.name):
                continue
            is_upg = "upgrades" in p.name
            is_fn = "functions" in p.name
            for ln in p.read_text(encoding="utf-8").splitlines():
                if not ln.strip():
                    continue
                r = json.loads(ln)
                if not isinstance(r, dict) or "va" not in r:
                    continue
                va = int(r["va"], 16) if isinstance(r["va"], str) else r["va"]
                if is_fn:
                    prior_fn_vas.add(va)
                    if "entry_va" in r:
                        prior_fn_vas.add(int(r["entry_va"], 16))
                if is_upg or r.get("state") == "SPEC_READY":
                    prior_spec_vas.add(va)
                elif r.get("state") == "DECOMPILED":
                    prior_dec_vas.add(va)

        last_va = -1
        for r in f2:
            va = int(r["va"], 16)
            eff = int(r.get("entry_va", r["va"]), 16)
            self.assertEqual(va & 1, 0)
            self.assertGreater(va, last_va)
            last_va = va
            self.assertGreaterEqual(va, 0x63AA0000)
            self.assertLess(va, 0x63C40000)
            self.assertEqual(r["from_state"], "UNMAPPED")
            self.assertNotIn(va, prior_fn_vas)
            self.assertNotIn(eff, prior_fn_vas)
            if r["state"] == "SPEC_READY":
                self.assertEqual(r["visited_insns"], r["body_insns"])
                self.assertGreaterEqual(len(r["winning_runs"]), 2)

        last_va = -1
        for r in u3:
            va = int(r["va"], 16)
            self.assertEqual(va & 1, 0)
            self.assertGreater(va, last_va)
            last_va = va
            self.assertGreaterEqual(va, 0x63AA0000)
            self.assertLess(va, 0x63C40000)
            self.assertEqual(r["from_state"], "DECOMPILED")
            self.assertEqual(r["state"], "SPEC_READY")
            self.assertEqual(r["visited_insns"], r["body_insns"])
            self.assertGreaterEqual(len(r["winning_runs"]), 2)
            self.assertNotIn(va, prior_spec_vas)
            self.assertIn(va, prior_dec_vas)

        s9r = json.loads(SHARD_9R_PATH.read_text(encoding="utf-8"))
        fn = s9r["functions"]
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], fn["total"])
        self.assertTrue(any("E6014" in n for n in s9r["notes"]))

    def test_verbatim_uipc_result_boolean_0x63b1cec8_in_unicorn(self) -> None:
        blob = bytes.fromhex(UIPC_RESULT_NORM_0X63B1CEC8_HEX)
        self.assertEqual(len(blob), 10)
        insns = list(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(blob, 0x63B1CEC8))
        self.assertEqual(insns[0].mnemonic, "rsbs.w")
        self.assertEqual(insns[-1].mnemonic, "pop")

        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        code_va, stack_va, ret_va = 0x63B1C000, 0x20000000, 0x63B1CFF0
        mu.mem_map(code_va, 0x1000)
        mu.mem_map(stack_va, 0x1000)
        mu.mem_write(0x63B1CEC8, blob)
        mu.mem_write(ret_va, b"\x70\x47")

        def run_norm(osal_rc: int) -> int:
            sp = stack_va + 0x800
            mu.mem_write(sp, struct.pack("<2I", 0xCAFEBABE, ret_va | 1))
            mu.reg_write(UC_ARM_REG_R4, osal_rc & 0xFFFFFFFF)
            mu.reg_write(UC_ARM_REG_SP, sp)
            mu.emu_start(0x63B1CEC8 | 1, ret_va)
            self.assertEqual(mu.reg_read(UC_ARM_REG_R4), 0xCAFEBABE)
            return mu.reg_read(UC_ARM_REG_R0)

        # OSAL_OK (0) -> boolean 1; any nonzero OSAL error (-1023, -1, +2) -> boolean 0
        self.assertEqual(run_norm(0), 1)
        self.assertEqual(run_norm((-1023) & 0xFFFFFFFF), 0)
        self.assertEqual(run_norm(0xFFFFFFFF), 0)
        self.assertEqual(run_norm(2), 0)

    def test_live_suite_skips_cleanly_without_firmware(self) -> None:
        with mock.patch.dict(os.environ, {"AVCAM_BIN": "__missing__"}):
            self.assertIsNone(_find_tar_and_db())
            with self.assertRaises(unittest.SkipTest):
                LinkedS9RS4BandV6DualUipcTests.setUpClass()


class LinkedS9RS4BandV6DualUipcTests(unittest.TestCase):
    """Live Dual-UIPC Unicorn re-verification of all 124 SPEC_READY + 12 DECOMPILED E6014 contracts."""

    harness: lv4.LinkedHarnessV4 | None = None
    index: leaf_specs.Index | None = None
    book: lv3.WitnessBookV3 | None = None
    uipc_snaps: tuple | None = None

    @classmethod
    def setUpClass(cls) -> None:
        found = _find_tar_and_db()
        if found is None:
            raise unittest.SkipTest("Local extracted ILCE-6400 2.00 firmware or avcam_map.sqlite not present")
        tar_root, db_path = found
        orig_exts = lv2.ALLOWED_KERNEL_EXTS_V2
        lv2.ALLOWED_KERNEL_EXTS_V2 = KERNEL_LOCK_INIT_EXTS
        try:
            rt_idx = sorted(KERNEL_LOCK_INIT_EXTS).index("__rt_mutex_init")
            rt_slot = 0x001F0000 + 4 * rt_idx

            class _OomHarness(lv4.LinkedHarnessV4):
                def _boot_call(self, fn_va: int, *args) -> None:
                    if fn_va < 0x00118000:
                        hk = self.mu.hook_add(UC_HOOK_CODE, lambda u, _a, _s, _d: u.emu_stop(), begin=rt_slot, end=rt_slot)
                        try:
                            super()._boot_call(fn_va, *args)
                        finally:
                            self.mu.hook_del(hk)
                    else:
                        super()._boot_call(fn_va, *args)

            h_oom = _OomHarness(tar_root)
            mod_oom = bytes(h_oom.mu.mem_read(0x00100000, 0x18000))
            low_oom = bytes(h_oom.mu.mem_read(0x00300000, 0x380000))
            km_oom = h_oom.km_boot
            del h_oom

            h = lv4.LinkedHarnessV4(tar_root)
            for sp_pg in range(0x00200000, 0x00220000, 0x2000):
                h.mu.mem_write(sp_pg + 8, struct.pack("<II", 0x70000000, h.tasks))
            h.low_ram_snap = bytes(h.mu.mem_read(0x00200000, 0x690000))
            mod_live = bytes(h.mu.mem_read(0x00100000, 0x18000))
            low_live = bytes(h.mu.mem_read(0x00300000, 0x380000))
            km_live = h.km_boot

            cls.harness = h
            cls.uipc_snaps = (mod_live, low_live, km_live, mod_oom, low_oom, km_oom)
            cls.index = leaf_specs.Index(db_path)
            cls.book = lv3.WitnessBookV3(h.img, cls.index, db_path, REPO_ROOT)
        finally:
            lv2.ALLOWED_KERNEL_EXTS_V2 = orig_exts

    def test_re_verify_all_124_spec_ready_and_12_decompiled_in_dual_uipc_vm(self) -> None:
        assert self.harness is not None and self.book is not None and self.uipc_snaps is not None
        h = self.harness
        mu = h.mu
        p0, p1, p2, p3 = h.p0, h.p1, h.p2, h.p3
        mod_live, low_live, km_live, mod_oom, low_oom, km_oom = self.uipc_snaps
        zero_8k = b"\x00" * 0x8000
        vec_words = [h.low_lvl1 + ((i % 16) * 0x40) for i in range(0x8000 // 4)]
        vec_8k = struct.pack(f"<{len(vec_words)}I", *vec_words)
        seq_words = [(i % 17) for i in range(0x8000 // 4)]
        seq_8k = struct.pack(f"<{len(seq_words)}I", *seq_words)
        tmpl_lvl4 = lv3.v2._pack_ptr_page(0x00044000, 0x8000)
        tmpl_lvl5 = lv3.v2._pack_ptr_page(0x00054000, 0x8000)
        zero_bss_ws = b"\x00" * 0x100000

        f2 = [json.loads(ln) for ln in FUNCTIONS_2_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
        u3 = [json.loads(ln) for ln in UPGRADES_3_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]

        for rec in f2 + u3:
            va = int(rec["va"], 16)
            resolved = _decode_any_s4(self.book, va, rec["index_size"]) if rec["from_state"] == "UNMAPPED" else lv4.resolve_and_decode_v4(self.book, va, rec["index_size"])
            self.assertIsNotNone(resolved, rec["va"])
            entry_va, _wit, cfg = resolved
            local_pcs, req_edges, _callees, _imms, _br = cfg
            self.assertEqual(len(local_pcs), rec["body_insns"], rec["va"])

            body_bytes = b"".join(
                bytes(next(self.book.md_strict.disasm(h.img[pc - lv4.BASE : pc - lv4.BASE + 4], pc)).bytes)
                for pc in sorted(local_pcs)
            )
            self.assertEqual(hashlib.sha256(body_bytes).hexdigest(), rec["body_sha256"], rec["va"])

            if rec["state"] != "SPEC_READY":
                continue

            h.reset_for_fn()
            mu.mem_write(0x20200000, zero_bss_ws)
            v_pcs: list[int] = []
            vhk = mu.hook_add(
                UC_HOOK_CODE,
                lambda _u, a, _s, _d, lp=local_pcs: v_pcs.append(a) if a in lp else None,
                begin=entry_va,
                end=max(local_pcs) + 4,
            )
            c_vis: set[int] = set()
            c_edg: set[tuple[int, int]] = set()
            r_items: list[list] = []
            try:
                for w in rec["winning_runs"]:
                    r0, r1, r2, r3 = w["regs"]
                    mode = int(w["m"])
                    lf_one = bool(w["lf"])
                    ulive = bool(w["u"])
                    vp = int(w["vp"])
                    h.stub_hits.clear()
                    h.unhandled_ext_hits.clear()
                    v_pcs.clear()
                    if ulive:
                        mu.mem_write(0x00100000, mod_live)
                        mu.mem_write(0x00300000, low_live)
                        h.kmalloc_cur[0] = km_live
                    else:
                        mu.mem_write(0x00100000, mod_oom)
                        mu.mem_write(0x00300000, low_oom)
                        h.kmalloc_cur[0] = km_oom
                    _setup_mode(mu, h, mode, zero_8k, vec_8k, seq_8k, tmpl_lvl4, tmpl_lvl5, lf_one, r0, vp)
                    saved: list[tuple[int, bytes]] = []
                    for idx_b, ba in enumerate(w["bss"]):
                        saved.append((ba, bytes(mu.mem_read(ba, 4))))
                        ws_addr = 0x20204000 + idx_b * 0x10000
                        mu.mem_write(ba, struct.pack("<I", ws_addr if mode in (1, 2, 3) else p3))
                    for ma, msz, mv in w["mp"]:
                        a4 = ma & ~3
                        orig4 = struct.unpack("<I", mu.mem_read(a4, 4))[0]
                        if not (lv4.BASE <= (orig4 & ~1) < lv4.CODE_END):
                            saved.append((ma, bytes(mu.mem_read(ma, msz))))
                            mu.mem_write(ma, _pack_val(msz, mv))
                    mu.mem_write(h.sp_init, struct.pack("<8I", p2, p3, p0, p1, p2, p3, 0, 1))
                    for cs_r in lv3.v2.CALLEE_SAVED_REGS:
                        mu.reg_write(cs_r, 0x55AA0000 | cs_r)
                    mu.reg_write(UC_ARM_REG_C13_C0_3, h.threads)
                    mu.reg_write(UC_ARM_REG_CPSR, 0x13)
                    mu.reg_write(UC_ARM_REG_FPSCR, 0)
                    mu.reg_write(UC_ARM_REG_R12, 0)
                    for dr in lv3.VFP_D_REGS:
                        mu.reg_write(dr, 0)
                    mu.reg_write(UC_ARM_REG_R0, r0)
                    mu.reg_write(UC_ARM_REG_R1, r1)
                    mu.reg_write(UC_ARM_REG_R2, r2)
                    mu.reg_write(UC_ARM_REG_R3, r3)
                    mu.reg_write(UC_ARM_REG_SP, h.sp_init)
                    mu.reg_write(UC_ARM_REG_LR, h.ret_base | 1)
                    mu.emu_start(entry_va | 1, h.ret_base, count=60_000)
                    for ma, orig_b in reversed(saved):
                        mu.mem_write(ma, orig_b)
                    self.assertEqual(mu.reg_read(UC_ARM_REG_PC), h.ret_base, rec["va"])
                    self.assertEqual(mu.reg_read(UC_ARM_REG_SP), h.sp_init, rec["va"])
                    self.assertEqual(h.stub_hits, [], rec["va"])
                    self.assertEqual(h.unhandled_ext_hits, [], rec["va"])
                    for cs_r in lv3.v2.CALLEE_SAVED_REGS:
                        self.assertEqual(mu.reg_read(cs_r), 0x55AA0000 | cs_r, rec["va"])
                    ret_r0 = mu.reg_read(UC_ARM_REG_R0)
                    c_vis.update(v_pcs)
                    c_edg.update(zip(v_pcs, v_pcs[1:]))
                    r_items.append([w["name"], [r0, r1, r2, r3], ret_r0, len(v_pcs)])
            finally:
                mu.hook_del(vhk)
            mu.mem_write(0x00100000, mod_live)
            mu.mem_write(0x00300000, low_live)
            h.kmalloc_cur[0] = km_live

            self.assertGreaterEqual(len(r_items), 2, rec["va"])
            self.assertEqual(c_vis, local_pcs, rec["va"])
            self.assertTrue(all(e in c_edg for e in req_edges), rec["va"])
            digest = hashlib.sha256(
                json.dumps(
                    {
                        "entry": f"{entry_va:#010x}",
                        "grade": "SPEC_READY",
                        "local_pcs": sorted(local_pcs),
                        "visited_pcs": sorted(local_pcs),
                        "runs": r_items,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest()
            self.assertEqual(digest, rec["receipt_sha256"], rec["va"])


if __name__ == "__main__":
    unittest.main()
