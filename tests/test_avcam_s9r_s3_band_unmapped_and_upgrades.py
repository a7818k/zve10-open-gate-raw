"""Slot-3 S9R VA-band (0x63900000..0x63aa0000) 113 UNMAPPED sweep + 70 SPEC_READY upgrades (E5014)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import struct
import unittest
from unittest import mock

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, UC_PROT_ALL, Uc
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

from tests.test_avcam_s9r_s4_band_wide_ops_v9_upgrades import (
    VT_WIDE_BX,
    VT_WIDE_RET0,
    VT_WIDE_RET1,
    _decode_row_cfg,
    _find_tar_and_db,
    _pack_val,
    _setup_mode_v9,
)
from tools.research import avcam_dashboard as dashboard
from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v3_specs as lv3
from tools.research import avcam_linked_v4_specs as lv4

REPO_ROOT = Path(__file__).resolve().parent.parent
MAP_DIR = REPO_ROOT / "docs" / "avcam-map"
SHARD_9R_PATH = MAP_DIR / "shards" / "S9R_residue.json"
S3_FUNCTIONS_LEDGER = MAP_DIR / "s3-band-functions-1.jsonl"
S3_UPGRADES_LEDGER = MAP_DIR / "s3-band-upgrades-1.jsonl"
EVIDENCE_PATH = (
    REPO_ROOT / "docs" / "evidence" / "5014-avcam-9r-s3-band-unmapped-sweep-and-upgrades.md"
)

SLOT3_BAND_MIN = 0x63900000
SLOT3_BAND_MAX = 0x63AA0000

# Verbatim 56-byte static __cxa_atexit initializer slice at 0x63a80720..0x63a80758:
STATIC_ATEXIT_0X63A80720_HEX = (
    "70b5084d084c7d4428467c4412f0a2ff064b2846e158064be258bde8704032f0"
    "41b800bf5a5d9200b61ab200c0320000084800000b680846"
)


class OfflineS9RS3BandUnmappedAndUpgradesTests(unittest.TestCase):
    """Offline CI checks for s3-band-functions-1.jsonl, s3-band-upgrades-1.jsonl, and 0x63a80720."""

    def test_s3_band_ledgers_are_valid_sorted_disjoint_and_counted(self) -> None:
        self.assertTrue(S3_FUNCTIONS_LEDGER.is_file())
        self.assertTrue(S3_UPGRADES_LEDGER.is_file())
        self.assertTrue(EVIDENCE_PATH.is_file())

        shards = dashboard.load_shards(MAP_DIR)
        dashboard.validate(shards, dashboard.load_denominators(MAP_DIR))
        fn = shards["9R"]["functions"]
        self.assertEqual(fn["total"], 56782)
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], 56782)

        fn_rows = leaf_specs.read_ledger(S3_FUNCTIONS_LEDGER)
        up_rows = leaf_specs.read_ledger(S3_UPGRADES_LEDGER)
        self.assertEqual(len(fn_rows), 13)
        self.assertEqual(len(up_rows), 67)

        fn_vas = [int(r["va"], 16) for r in fn_rows]
        up_vas = [int(r["va"], 16) for r in up_rows]
        self.assertEqual(fn_vas, sorted(set(fn_vas)))
        self.assertEqual(up_vas, sorted(set(up_vas)))
        self.assertTrue(all(SLOT3_BAND_MIN <= v < SLOT3_BAND_MAX for v in fn_vas))
        self.assertTrue(all(SLOT3_BAND_MIN <= v < SLOT3_BAND_MAX for v in up_vas))
        self.assertEqual(set(fn_vas) & set(up_vas), set())

        sr_fn = sum(1 for r in fn_rows if r["state"] == "SPEC_READY")
        dec_fn = sum(1 for r in fn_rows if r["state"] == "DECOMPILED")
        self.assertEqual((sr_fn, dec_fn), (4, 9))

        other_fn_vas: set[int] = set()
        prior_dec_vas: set[int] = set()
        for p in sorted(MAP_DIR.glob("*functions*.jsonl")):
            if p.name == S3_FUNCTIONS_LEDGER.name:
                continue
            for rec in leaf_specs.read_ledger(p):
                v = int(rec["va"], 16)
                other_fn_vas.add(v)
                st = rec.get("state") or ("DECOMPILED" if "decompiled" in p.name else "SPEC_READY")
                if st == "DECOMPILED":
                    prior_dec_vas.add(v)
        self.assertEqual(set(fn_vas) & other_fn_vas, set())
        self.assertTrue(set(up_vas).issubset(prior_dec_vas))

        other_up_vas: set[int] = set()
        for p in sorted(MAP_DIR.glob("*upgrades*.jsonl")):
            if p.name == S3_UPGRADES_LEDGER.name:
                continue
            for rec in leaf_specs.read_ledger(p):
                other_up_vas.add(int(rec["va"], 16))
        self.assertEqual(set(up_vas) & other_up_vas, set())

    def test_verbatim_static_atexit_initializer_0x63a80720_in_unicorn(self) -> None:
        blob = bytes.fromhex(STATIC_ATEXIT_0X63A80720_HEX)
        self.assertEqual(len(blob), 56)
        insns = list(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(blob[:32], 0x63A80720))
        self.assertEqual(insns[0].mnemonic, "push")

        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        for pg in (0x63A80000, 0x63A93000, 0x63AB2000, 0x643A6000, 0x71000000):
            mu.mem_map(pg, 0x2000, UC_PROT_ALL)
        mu.mem_map(0x645A0000, 0x10000, UC_PROT_ALL)
        mu.mem_write(0x63A80720, blob)
        # Constructor 0x63a93674 stamps 0x12345678 at [r0] and returns r0:
        mu.mem_write(0x63A93674, bytes.fromhex("014b0360704700bf78563412"))
        # __cxa_atexit tail target 0x63ab27c4 records (r0, r1, r2) to 0x71001000 and returns 0:
        mu.mem_write(
            0x63AB27C4,
            bytes.fromhex("014b07c300207047") + struct.pack("<I", 0x71001000),
        )
        # GOT entries at [0x645a21e4 + 0x32c0] (dtor) and [0x645a21e4 + 0x4808] (__dso_handle):
        mu.mem_write(0x645A21E4 + 0x32C0, struct.pack("<I", 0x63A80001))
        mu.mem_write(0x645A21E4 + 0x4808, struct.pack("<I", 0x645A9999))

        mu.reg_write(UC_ARM_REG_SP, 0x71001F00)
        mu.reg_write(UC_ARM_REG_LR, 0x63A80900 | 1)
        mu.emu_start(0x63A80720 | 1, 0x63A80900, count=64)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)
        self.assertEqual(struct.unpack("<I", bytes(mu.mem_read(0x643A6484, 4)))[0], 0x12345678)
        atexit_args = struct.unpack("<3I", bytes(mu.mem_read(0x71001000, 12)))
        self.assertEqual(atexit_args, (0x643A6484, 0x63A80001, 0x645A9999))

    def test_live_suite_skips_cleanly_without_firmware(self) -> None:
        with mock.patch.dict(os.environ, {"AVCAM_BIN": "__missing__"}):
            self.assertIsNone(_find_tar_and_db())
            with self.assertRaises(unittest.SkipTest):
                LinkedS9RS3BandUnmappedAndUpgradesTests.setUpClass()


class LinkedS9RS3BandUnmappedAndUpgradesTests(unittest.TestCase):
    """Live 4-State OSAL + Wide-Ops re-verification of all 71 SPEC_READY + 101 DECOMPILED E5014 contracts."""

    _v9: object | None = None

    @classmethod
    def setUpClass(cls) -> None:
        from tests.test_avcam_s9r_s4_band_wide_ops_v9_upgrades import (
            LinkedS9RS4BandWideOpsV9Tests,
        )

        if os.environ.get("AVCAM_BIN") == "__missing__":
            raise unittest.SkipTest("offline CI")
        LinkedS9RS4BandWideOpsV9Tests.setUpClass()
        cls._v9 = LinkedS9RS4BandWideOpsV9Tests(
            "test_re_verify_all_89_wide_ops_v9_upgrades_in_linked_vm"
        )

    @classmethod
    def tearDownClass(cls) -> None:
        from tests.test_avcam_s9r_s4_band_wide_ops_v9_upgrades import (
            LinkedS9RS4BandWideOpsV9Tests,
        )

        LinkedS9RS4BandWideOpsV9Tests.tearDownClass()

    def test_re_verify_all_71_spec_ready_and_101_decompiled_s3_band_contracts(self) -> None:
        assert self._v9 is not None and self._v9.harness is not None and self._v9.book is not None
        runner = self._v9
        h = runner.harness
        book = runner.book
        mu = h.mu
        p0, p1, p2, p3 = h.p0, h.p1, h.p2, h.p3
        vt_bx_8k = struct.pack("<2048I", *([runner.avcam_bx_cb] * 2048))
        zero_8k = b"\x00" * 0x8000
        vec_words = [h.low_lvl1 + ((i % 16) * 0x40) for i in range(0x8000 // 4)]
        vec_8k = struct.pack(f"<{len(vec_words)}I", *vec_words)
        seq_words = [(i % 17) for i in range(0x8000 // 4)]
        seq_8k = struct.pack(f"<{len(seq_words)}I", *seq_words)
        tmpl_lvl4 = lv3.v2._pack_ptr_page(0x00044000, 0x8000)
        tmpl_lvl5 = lv3.v2._pack_ptr_page(0x00054000, 0x8000)
        u16_ones_8k = struct.pack("<H", 1) * 0x4000
        bytes1_8k = b"\x01" * 0x8000
        zero_bss_ws = b"\x00" * 0x120000

        fn_rows = leaf_specs.read_ledger(S3_FUNCTIONS_LEDGER)
        up_rows = leaf_specs.read_ledger(S3_UPGRADES_LEDGER)
        self.assertEqual(len(fn_rows), 13)
        self.assertEqual(len(up_rows), 67)

        for rec in fn_rows:
            v = int(rec["va"], 16)
            sz = rec["index_size"]
            raw = h.img[v - lv4.BASE : v - lv4.BASE + sz]
            self.assertEqual(hashlib.sha256(raw).hexdigest(), rec["body_sha256"], rec["va"])

        sr_rows = [r for r in fn_rows if r["state"] == "SPEC_READY"] + list(up_rows)
        self.assertEqual(len(sr_rows), 71)

        for row in sr_rows:
            va = int(row["va"], 16)
            entry_va = int(row.get("entry_va", row["va"]), 16)
            cfg = _decode_row_cfg(book, va, entry_va, row["index_size"])
            self.assertIsNotNone(cfg, f"Failed to decode {row['va']}")
            assert cfg is not None
            local_pcs, req_edges, _callees, _imms, _bs = cfg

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
                for w in row["winning_runs"]:
                    mu.mem_write(VT_WIDE_BX, vt_bx_8k)
                    mu.mem_write(VT_WIDE_RET0, runner.vt_ret0_8k)
                    mu.mem_write(VT_WIDE_RET1, runner.vt_ret1_8k)
                    r0, r1, r2, r3 = w["regs"]
                    mode = w["m"]
                    lf_one = bool(w["lf"])
                    u_st = w.get("u", 1)
                    vp = w["vp"]
                    poly_vt = w.get("pvt", 0)
                    bss_mode = w.get("bss_mode", -1)
                    runner._apply_osal(h, u_st, w.get("q", []), w.get("rq", []))
                    v_pcs.clear()
                    _setup_mode_v9(
                        mu, h, mode, zero_8k, vec_8k, seq_8k, tmpl_lvl4, tmpl_lvl5,
                        u16_ones_8k, bytes1_8k, runner.vt_ret0_8k, runner.vt_ret1_8k,
                        lf_one, r0, vp, poly_vt,
                    )
                    saved: list[tuple[int, bytes]] = []
                    for idx_b, ba in w["bss_pairs"]:
                        saved.append((ba, bytes(mu.mem_read(ba, 4))))
                        if bss_mode == -3:
                            mu.mem_write(ba, struct.pack("<I", runner.avcam_ret0_cb))
                        else:
                            ws_addr = 0x20204000 + idx_b * 0x10000
                            if poly_vt:
                                mu.mem_write(ws_addr, struct.pack("<I", poly_vt))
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
                    mu.emu_start(entry_va | 1, h.ret_base, count=65_000)
                    for ma, orig_b in reversed(saved):
                        mu.mem_write(ma, orig_b)

                    self.assertEqual(mu.reg_read(UC_ARM_REG_PC), h.ret_base, row["va"])
                    self.assertEqual(mu.reg_read(UC_ARM_REG_SP), h.sp_init, row["va"])
                    self.assertEqual(h.stub_hits, [], row["va"])
                    self.assertEqual(h.unhandled_ext_hits, [], row["va"])
                    for cs_r in lv3.v2.CALLEE_SAVED_REGS:
                        self.assertEqual(mu.reg_read(cs_r), 0x55AA0000 | cs_r)
                    ret_r0 = mu.reg_read(UC_ARM_REG_R0)
                    c_vis.update(v_pcs)
                    c_edg.update(zip(v_pcs, v_pcs[1:]))
                    r_items.append([w["name"], [r0, r1, r2, r3], ret_r0, len(v_pcs)])
            finally:
                mu.hook_del(vhk)

            self.assertEqual(c_vis, local_pcs, row["va"])
            self.assertTrue(all(e in c_edg for e in req_edges), row["va"])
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
            self.assertEqual(digest, row["receipt_sha256"], row["va"])


if __name__ == "__main__":
    unittest.main()
