"""Slot-1 S9R VA-band (0x635c6000..0x63760000) 161 UNMAPPED closure + 8 SPEC_READY upgrades (E3107)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import unittest

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import (
    UC_ARCH_ARM,
    UC_HOOK_CODE,
    UC_HOOK_INTR,
    UC_HOOK_MEM_PROT,
    UC_HOOK_MEM_UNMAPPED,
    UC_HOOK_MEM_WRITE,
    UC_MODE_THUMB,
    UC_PROT_ALL,
    UC_PROT_READ,
    UC_PROT_WRITE,
    Uc,
)
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP

from tests.test_avcam_s9r_s4_band_wide_ops_v9_upgrades import _find_tar_and_db
from tools.research import avcam_dashboard as dashboard
from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v2_specs as lv2
from tools.research import avcam_linked_v3_specs as lv3
from tools.research import avcam_linked_v4_specs as lv4
from tools.research import avcam_linked_v6_specs as lv6
from tools.research import avcam_linked_v8_specs as lv8
from tools.research import avcam_linked_v9_specs as lv9

REPO_ROOT = Path(__file__).resolve().parent.parent
MAP_DIR = REPO_ROOT / "docs" / "avcam-map"
SHARD_9R_PATH = MAP_DIR / "shards" / "S9R_residue.json"
S1_FUNCTIONS_LEDGER = MAP_DIR / "s1-band-functions-1.jsonl"
S1_UPGRADES_LEDGER = MAP_DIR / "s1-band-upgrades-1.jsonl"
EVIDENCE_PATH = (
    REPO_ROOT / "docs" / "evidence" / "3107-avcam-9r-s1-band-unmapped-and-upgrades.md"
)

SLOT1_BAND_MIN = 0x635C6000
SLOT1_BAND_MAX = 0x63760000

# Verbatim 3-level C++ inheritance destructor chain for 0x636b473a (pre-prologue 0x636b4734):
#   0x636b4734..0x636b4754 (32 B): Derived::~Derived() -> bl 0x636b1bf0
#   0x636b1bf0..0x636b1c10 (32 B): Mid::~Mid()         -> bl 0x636b08c4
#   0x636b08c4..0x636b08dc (24 B): Base::~Base()       -> bx lr
DERIVED_DTOR_0X636B4734_HEX = "054b064a7b4410b504469b5808330360fdf754fa204610bda8daee00e0830000"
MID_DTOR_0X636B1BF0_HEX = "054b064a7b4410b504469b5808330360fef760fe204610bdec05ef001c0a0000"
BASE_DTOR_0X636B08C4_HEX = "034b044a7b449b5808330360704700bf1819ef000c3f0000"

# All 150 byte-proven literal-pool constant entries in [0x635c6000, 0x63760000) (UNMAPPED -> LOCATED):
#   (pool_va, kind, referencing_ldr_or_vldr_va)
S1_LITERAL_POOLS: tuple[tuple[int, str, int], ...] = (
    (0x635C846C, "vldr64_hi", 0x635C8350), (0x635C850C, "vldr64_hi", 0x635C84D2), (0x635CED48, "ldr16", 0x635CE95C),
    (0x635DD738, "ldr16", 0x635DD6DC), (0x635DE794, "ldr16", 0x635DE764), (0x635DE798, "ldr16", 0x635DE76A),
    (0x635E6C04, "ldr16", 0x635E6BF4), (0x635E6C44, "ldr16", 0x635E6C10), (0x635E7674, "ldr16", 0x635E7300),
    (0x635E9AF0, "ldr16", 0x635E9ADC), (0x635E9B2C, "ldr16", 0x635E9AF8), (0x635E9BBC, "ldr16", 0x635E9B36),
    (0x635E9C3C, "ldr16", 0x635E9BEE), (0x635E9C40, "ldr16", 0x635E9BF8), (0x635E9C44, "ldr16", 0x635E9C14),
    (0x635FDD9C, "ldr16", 0x635FDCCC), (0x63606C60, "ldr16", 0x63606C48), (0x63606C90, "ldr16", 0x63606C70),
    (0x63606CD0, "ldr16", 0x63606C9C), (0x636106AC, "ldr16", 0x63610688), (0x63616CB8, "ldr16", 0x63616CA8),
    (0x63616CE4, "ldr16", 0x63616CC0), (0x63634254, "ldr16", 0x636341DC), (0x63636C78, "ldr16", 0x63636C6C),
    (0x63636C8C, "ldr16", 0x63636C80), (0x63636CA8, "ldr16", 0x63636C94), (0x63636CC4, "ldr16", 0x63636CB0),
    (0x63636D20, "ldr16", 0x63636CD0), (0x63638EEC, "ldr16", 0x63638EA2), (0x63638EF0, "ldr16", 0x63638ECE),
    (0x63638F4C, "ldr16", 0x63638F02), (0x63638F50, "ldr16", 0x63638F06), (0x63638F54, "ldr16", 0x63638F32),
    (0x63639044, "ldr16", 0x63638FEA), (0x63639048, "ldr16", 0x63638FEC), (0x6364C99C, "ldr16", 0x6364C946),
    (0x6364C9A0, "ldr16", 0x6364C952), (0x63652958, "ldr16", 0x636528CA), (0x636615C4, "ldr16", 0x63661420),
    (0x63661DA8, "ldr32", 0x6366199C), (0x63661DB4, "ldr16", 0x636619F2), (0x63662708, "ldr16", 0x63662564),
    (0x636633FC, "ldr16", 0x63663258), (0x6366348C, "ldr16", 0x636632E8), (0x63666D20, "ldr16", 0x63666C94),
    (0x6366CB6C, "ldr16", 0x6366CA98), (0x63675678, "ldr32", 0x63675228), (0x636756A4, "ldr16", 0x6367545E),
    (0x636756A8, "ldr16", 0x63675490), (0x636756AC, "ldr16", 0x636754C2), (0x636756B0, "ldr16", 0x636754F4),
    (0x636756B4, "ldr16", 0x63675526), (0x636756B8, "ldr16", 0x63675558), (0x636756BC, "ldr16", 0x6367558A),
    (0x636756C0, "ldr16", 0x636755BC), (0x636756C4, "ldr16", 0x636755EE), (0x63675DCC, "ldr16", 0x63675DB0),
    (0x63675E90, "ldr16", 0x63675E42), (0x6367C4D8, "ldr16", 0x6367C3AE), (0x636883BC, "ldr16", 0x63688390),
    (0x6368840C, "ldr16", 0x636883E2), (0x636884D0, "ldr16", 0x6368842C), (0x636884D8, "ldr16", 0x63688464),
    (0x636884E4, "ldr16", 0x636884BC), (0x6369DB64, "ldr16", 0x6369DB42), (0x6369DB68, "ldr16", 0x6369DB4E),
    (0x6369DBA8, "ldr16", 0x6369DB86), (0x6369DBAC, "ldr16", 0x6369DB92), (0x6369DBF0, "ldr16", 0x6369DBD6),
    (0x6369DC54, "ldr16", 0x6369DC2E), (0x6369DC98, "ldr16", 0x6369DC7E), (0x636A598C, "ldr16", 0x636A56B8),
    (0x636A5990, "ldr16", 0x636A56C8), (0x636BBE9C, "ldr16", 0x636BBE46), (0x636BBFA0, "ldr16", 0x636BBEDE),
    (0x636BBFAC, "ldr16", 0x636BBEFA), (0x636BBFBC, "ldr16", 0x636BBF72), (0x636BF468, "ldr16", 0x636BF3F0),
    (0x636C2A38, "ldr16", 0x636C29C4), (0x636C2BA4, "ldr16", 0x636C2A64), (0x636C6C18, "ldr16", 0x636C6C00),
    (0x636C6C38, "ldr16", 0x636C6C28), (0x636D3AC8, "ldr16", 0x636D3AA2), (0x636D3B38, "ldr16", 0x636D3AF0),
    (0x636D3B48, "ldr16", 0x636D3B18), (0x636DD710, "ldr16", 0x636DD434), (0x636DD7DC, "ldr16", 0x636DD458),
    (0x636DD91C, "ldr16", 0x636DD6A0), (0x636E6BEC, "ldr16", 0x636E6BDC), (0x636E6C0C, "ldr16", 0x636E6BFC),
    (0x636E6C2C, "ldr16", 0x636E6C1C), (0x636E6C78, "ldr16", 0x636E6C3A), (0x636E6C98, "ldr16", 0x636E6C88),
    (0x636E6CB8, "ldr16", 0x636E6CA8), (0x636E6CD8, "ldr16", 0x636E6CC8), (0x636EBD4C, "ldr16", 0x636EBD28),
    (0x636F6CC8, "ldr16", 0x636F6C32), (0x636FAD24, "ldr16", 0x636FAB20), (0x637021F8, "ldr16", 0x637020C8),
    (0x63706BF4, "ldr16", 0x63706BE4), (0x63706C14, "ldr16", 0x63706BFC), (0x63706C34, "ldr16", 0x63706C24),
    (0x63706C54, "ldr16", 0x63706C3C), (0x63706C74, "ldr16", 0x63706C64), (0x63706C94, "ldr16", 0x63706C84),
    (0x6370D6D0, "ldr16", 0x6370D5E6), (0x6370D6DC, "ldr16", 0x6370D604), (0x6370D73C, "ldr16", 0x6370D718),
    (0x63716130, "ldr32", 0x63715FF6), (0x63716134, "ldr16", 0x63716014), (0x63716138, "ldr16", 0x6371602C),
    (0x63716BEC, "ldr16", 0x63716BDC), (0x63716C0C, "ldr16", 0x63716BFC), (0x63716C2C, "ldr16", 0x63716C1C),
    (0x63716C4C, "ldr16", 0x63716C3C), (0x63716C6C, "ldr16", 0x63716C5C), (0x63716C8C, "ldr16", 0x63716C7C),
    (0x63716CAC, "ldr16", 0x63716C9C), (0x63716CCC, "ldr16", 0x63716CBC), (0x6371D694, "ldr16", 0x6371D64E),
    (0x6371EEE4, "ldr16", 0x6371EE06), (0x6371EEF0, "ldr16", 0x6371EE3E), (0x63722338, "ldr16", 0x6372218A),
    (0x6372233C, "ldr16", 0x63722194), (0x63724EF8, "ldr16", 0x63724CF4), (0x63726C2C, "ldr16", 0x63726C14),
    (0x637302A0, "ldr16", 0x637300E8), (0x637302B0, "ldr16", 0x6373010E), (0x637302B8, "ldr16", 0x63730124),
    (0x637302C0, "ldr16", 0x6373013A), (0x637302C8, "ldr16", 0x63730150), (0x637302D0, "ldr16", 0x63730168),
    (0x63732494, "ldr16", 0x637323DA), (0x63732498, "ldr16", 0x637323EE), (0x63736C00, "ldr16", 0x63736BF0),
    (0x63736C18, "ldr16", 0x63736C08), (0x63736C38, "ldr16", 0x63736C28), (0x63736C58, "ldr16", 0x63736C48),
    (0x63736C78, "ldr16", 0x63736C68), (0x63736C98, "ldr16", 0x63736C88), (0x63736CBC, "ldr16", 0x63736CA8),
    (0x63736CE0, "ldr16", 0x63736CCC), (0x6373748C, "ldr16", 0x637373A8), (0x63748E64, "ldr32", 0x6374888C),
    (0x6374AFF0, "ldr16", 0x6374AEA6), (0x63752A98, "ldr16", 0x63752A1C), (0x63752A9C, "ldr16", 0x63752A28),
    (0x63752AB4, "ldr16", 0x63752A7A), (0x63757A38, "ldr16", 0x637577D4), (0x6375DD5C, "ldr16", 0x6375DA58),
)


class S1HarnessV13(lv9.LinkedHarnessV9):
    """Slot-1 S9R v13 VM: 0x70000000 MMIO, 0x63aa2cec locale, dirty-page .data/.bss rollback, and SVC=0."""

    def __init__(self, tar_root: Path) -> None:
        super().__init__(tar_root)
        mapped = {b for b, _e, _p in self.mu.mem_regions()}
        if 0x70000000 not in mapped:
            self.mu.mem_map(0x70000000, 0x10000000, UC_PROT_READ | UC_PROT_WRITE)

        self.mu.hook_add(
            UC_HOOK_INTR,
            lambda u, intno, _d: u.reg_write(UC_ARM_REG_R0, 0) if intno == 2 else None,
        )

        def _on_mem_fault(u, _acc, _addr, _sz, _val, _d) -> bool:
            u.reg_write(UC_ARM_REG_PC, 0xFFFF0F00)
            return False

        self.mu.hook_add(UC_HOOK_MEM_UNMAPPED | UC_HOOK_MEM_PROT, _on_mem_fault)
        self.mu.mem_write(self.tasks + 8, struct.pack("<I", 0x0021E000))
        self.zero_struct_blob = b"\x00" * 0x2000

        tp_boot: list[int] = []
        self._run_v8(0x63AA2CEC, None, (0, 0, 0, 0), self.zero_low4, False, False, [], [], tp_boot, step_cap=500_000)
        s_classic = struct.unpack("<I", self.mu.mem_read(0x643A8DA4, 4))[0]
        if lv9.CODE_END <= s_classic < 0x64A00000:
            self.mu.mem_write(s_classic, struct.pack("<I", 0x100))
        self.rw_snap = bytes(self.mu.mem_read(lv9.CODE_END, len(self.rw_snap)))
        self.mu.mem_write(lv9.CODE_END | 0x80000000, self.rw_snap)

        self._dirty_rw: set[int] = set()
        self._dirty_mmio7: set[int] = set()

        def _on_rw_write(_u, _a, addr: int, sz: int, _v: int, _d: object) -> None:
            lo = addr & ~0xFFF
            hi = (addr + max(sz, 1) - 1) & ~0xFFF
            for pg in range(lo, hi + 0x1000, 0x1000):
                if lv9.CODE_END <= pg < lv9.CODE_END + len(self.rw_snap):
                    self._dirty_rw.add(pg)
                elif 0x70000000 <= pg < 0x80000000:
                    self._dirty_mmio7.add(pg)

        self.mu.hook_add(UC_HOOK_MEM_WRITE, _on_rw_write, begin=lv9.CODE_END, end=0x80000000)

    def _rollback_rw(self) -> None:
        for pg in self._dirty_rw:
            off = pg - lv9.CODE_END
            ln = min(0x1000, len(self.rw_snap) - off)
            if ln > 0:
                self.mu.mem_write(pg, self.rw_snap[off : off + ln])
        self._dirty_rw.clear()
        for pg in self._dirty_mmio7:
            self.mu.mem_write(pg, b"\x00" * 0x1000)
        self._dirty_mmio7.clear()

    def _run_v9(self, *args, **kwargs):
        try:
            return super()._run_v9(*args, **kwargs)
        finally:
            self._rollback_rw()


class OfflineS9RS1BandUnmappedAndUpgradesTests(unittest.TestCase):
    """Offline CI checks for s1-band-functions-1.jsonl, s1-band-upgrades-1.jsonl, and S1_LITERAL_POOLS."""

    def test_s1_band_ledgers_and_literal_pools_are_valid_sorted_and_disjoint(self) -> None:
        self.assertTrue(S1_FUNCTIONS_LEDGER.is_file())
        self.assertTrue(S1_UPGRADES_LEDGER.is_file())
        self.assertTrue(EVIDENCE_PATH.is_file())

        shards = dashboard.load_shards(MAP_DIR)
        dashboard.validate(shards, dashboard.load_denominators(MAP_DIR))
        fn = shards["9R"]["functions"]
        self.assertEqual(fn["total"], 56782)
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], 56782)
        self.assertTrue(any("E3107" in n for n in shards["9R"]["notes"]))

        fn_rows = leaf_specs.read_ledger(S1_FUNCTIONS_LEDGER)
        up_rows = leaf_specs.read_ledger(S1_UPGRADES_LEDGER)
        self.assertEqual(len(fn_rows), 11)
        self.assertEqual(len(up_rows), 8)
        self.assertEqual(len(S1_LITERAL_POOLS), 150)

        fn_vas = [int(r["va"], 16) for r in fn_rows]
        up_vas = [int(r["va"], 16) for r in up_rows]
        pool_vas = [p[0] for p in S1_LITERAL_POOLS]
        self.assertEqual(fn_vas, sorted(set(fn_vas)))
        self.assertEqual(up_vas, sorted(set(up_vas)))
        self.assertEqual(pool_vas, sorted(set(pool_vas)))
        self.assertTrue(all(SLOT1_BAND_MIN <= v < SLOT1_BAND_MAX for v in fn_vas))
        self.assertTrue(all(SLOT1_BAND_MIN <= v < SLOT1_BAND_MAX for v in up_vas))
        self.assertTrue(all(SLOT1_BAND_MIN <= v < SLOT1_BAND_MAX and v % 4 == 0 for v in pool_vas))
        self.assertEqual(set(fn_vas) & set(up_vas), set())
        self.assertEqual(set(fn_vas) & set(pool_vas), set())
        self.assertEqual(set(up_vas) & set(pool_vas), set())

        sr_fn = sum(1 for r in fn_rows if r["state"] == "SPEC_READY")
        dec_fn = sum(1 for r in fn_rows if r["state"] == "DECOMPILED")
        self.assertEqual((sr_fn, dec_fn), (3, 8))
        for r in up_rows:
            self.assertEqual(r["from_state"], "DECOMPILED")
            self.assertEqual(r["state"], "SPEC_READY")
            self.assertEqual(r["visited_insns"], r["body_insns"])
            self.assertGreaterEqual(len(r["clean_profiles"]), 2)

        other_fn_vas: set[int] = set()
        prior_dec_vas: set[int] = set()
        for p in sorted(MAP_DIR.glob("*functions*.jsonl")):
            if p.name == S1_FUNCTIONS_LEDGER.name:
                continue
            for rec in leaf_specs.read_ledger(p):
                v = int(rec["va"], 16)
                other_fn_vas.add(v)
                st = rec.get("state") or ("DECOMPILED" if "decompiled" in p.name else "SPEC_READY")
                if st == "DECOMPILED":
                    prior_dec_vas.add(v)
        self.assertEqual(set(fn_vas) & other_fn_vas, set())
        self.assertEqual(set(pool_vas) & other_fn_vas, set())
        self.assertTrue(set(up_vas).issubset(prior_dec_vas))

        other_up_vas: set[int] = set()
        for p in sorted(MAP_DIR.glob("*upgrades*.jsonl")):
            if p.name == S1_UPGRADES_LEDGER.name:
                continue
            for rec in leaf_specs.read_ledger(p):
                other_up_vas.add(int(rec["va"], 16))
        self.assertEqual(set(up_vas) & other_up_vas, set())

    def test_verbatim_3level_dtor_chain_0x636b473a_in_unicorn(self) -> None:
        """Execute verbatim 0x636b4734 -> 0x636b1bf0 -> 0x636b08c4 C++ destructor chain in Unicorn."""
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x636B0000, 0x10000, UC_PROT_ALL)
        mu.mem_map(0x645A0000, 0x10000, UC_PROT_ALL)
        mu.mem_map(0x20000000, 0x10000, UC_PROT_ALL)

        mu.mem_write(0x636B4734, bytes.fromhex(DERIVED_DTOR_0X636B4734_HEX))
        mu.mem_write(0x636B1BF0, bytes.fromhex(MID_DTOR_0X636B1BF0_HEX))
        mu.mem_write(0x636B08C4, bytes.fromhex(BASE_DTOR_0X636B08C4_HEX))

        # Populate exact PIC GOT slots referenced by the 3 destructors:
        #   0x636b473c + 0x00eedaa8 + 0x83e0 = 0x645aa5c4 -> Derived vtable (0x645a1000)
        #   0x636b1bf8 + 0x00ef05ec + 0x0a1c = 0x645a2c00 -> Mid vtable     (0x645a2000)
        #   0x636b08cc + 0x00ef1918 + 0x3f0c = 0x645a60f0 -> Base vtable    (0x645a3000)
        mu.mem_write(0x645AA5C4, struct.pack("<I", 0x645A1000))
        mu.mem_write(0x645A2C00, struct.pack("<I", 0x645A2000))
        mu.mem_write(0x645A60F0, struct.pack("<I", 0x645A3000))

        vtable_writes: list[int] = []
        visited_derived: set[int] = set()
        this_ptr = 0x20001000
        stop_va = 0x2000F000

        def _on_code(_u, addr: int, _sz: int, _d: object) -> None:
            if 0x636B4734 <= addr <= 0x636B474A:
                visited_derived.add(addr)

        def _on_write(_u, _a, addr: int, _sz: int, val: int, _d: object) -> None:
            if addr == this_ptr:
                vtable_writes.append(val & 0xFFFFFFFF)

        mu.hook_add(UC_HOOK_CODE, _on_code)
        mu.hook_add(UC_HOOK_MEM_WRITE, _on_write)
        mu.reg_write(UC_ARM_REG_SP, 0x2000E000)
        mu.reg_write(UC_ARM_REG_LR, stop_va | 1)
        mu.reg_write(UC_ARM_REG_R0, this_ptr)
        mu.emu_start(0x636B4734 | 1, stop_va, count=200)

        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), this_ptr)
        self.assertEqual(len(visited_derived), 11)
        self.assertEqual(vtable_writes, [0x645A1008, 0x645A2008, 0x645A3008])
        self.assertEqual(struct.unpack("<I", mu.mem_read(this_ptr, 4))[0], 0x645A3008)


class LiveS9RS1BandUnmappedAndUpgradesTests(unittest.TestCase):
    """Live 7-binary Unicorn + byte verification against extracted av-cam.bin and avcam_map.sqlite."""

    def test_live_literal_pools_and_19_s1_band_contracts(self) -> None:
        found = _find_tar_and_db()
        if found is None:
            self.skipTest("Local extracted firmware / avcam_map.sqlite not present")
        tar_root, db_path = found

        avcam_path = tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin"
        img = avcam_path.read_bytes()
        self.assertEqual(
            hashlib.sha256(img).hexdigest(),
            "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e",
        )
        idx = leaf_specs.Index(db_path)

        # 1. Verify all 150 S1_LITERAL_POOLS against live av-cam.bin instructions and SQLite index
        for pool_va, kind, ldr_va in S1_LITERAL_POOLS:
            self.assertIn(pool_va, idx.rows)
            self.assertEqual(idx.shard(pool_va), "9R")
            off = ldr_va - lv9.BASE
            hw0 = struct.unpack_from("<H", img, off)[0]
            if kind == "ldr16":
                self.assertEqual(hw0 & 0xF800, 0x4800)
                target = ((ldr_va + 4) & ~3) + (hw0 & 0xFF) * 4
                self.assertEqual(target, pool_va)
            elif kind == "ldr32":
                self.assertIn(hw0, (0xF8DF, 0xF85F))
                hw1 = struct.unpack_from("<H", img, off + 2)[0]
                imm = (hw1 & 0xFFF) if (hw0 & 0x0080) else -(hw1 & 0xFFF)
                target = ((ldr_va + 4) & ~3) + imm
                self.assertEqual(target, pool_va)
            elif kind == "vldr64_hi":
                self.assertIn(hw0 & 0xFFBF, (0xED9F, 0xED1F))
                hw1 = struct.unpack_from("<H", img, off + 2)[0]
                self.assertEqual(hw1 & 0x0F00, 0x0B00)
                imm = (hw1 & 0xFF) * 4
                target = ((ldr_va + 4) & ~3) + (imm if (hw0 & 0x0080) else -imm)
                self.assertEqual(target + 4, pool_va)
            else:
                self.fail(f"Unexpected literal-pool kind {kind}")

        # 2. Cold-verify all 11 s1-band-functions-1.jsonl + 8 s1-band-upgrades-1.jsonl rows
        harness = S1HarnessV13(tar_root)
        md_strict = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md_strict.detail = True
        md_thumb = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        all_rows = leaf_specs.read_ledger(S1_FUNCTIONS_LEDGER) + leaf_specs.read_ledger(S1_UPGRADES_LEDGER)
        self.assertEqual(len(all_rows), 19)

        for rec in all_rows:
            va = int(rec["va"], 16)
            entry_va = int(rec.get("entry_va", rec["va"]), 16)
            size = rec["index_size"]
            if rec.get("decode_mode") == "DECOMPILED_LINEAR_BOUNDS":
                insns = []
                off = entry_va - lv9.BASE
                limit_off = min(len(img), (va - lv9.BASE) + max(size, 4))
                while off < limit_off and len(insns) < 1024:
                    step = list(md_thumb.disasm(img[off : off + 4], lv9.BASE + off, count=1))
                    if not step:
                        break
                    insns.append(step[0])
                    off += step[0].size
                self.assertEqual(len(insns), rec["body_insns"])
                bsha = hashlib.sha256(b"".join(bytes(i.bytes) for i in insns)).hexdigest()
                self.assertEqual(bsha, rec["body_sha256"])
                continue

            cfg = lv2.decode_local_cfg_v2(img, md_strict, entry_va, va + size, max_insns=768)
            if cfg is None:
                cfg = lv2.decode_local_cfg_v2(img, md_strict, entry_va, lv9.CODE_END, max_insns=768)
            self.assertIsNotNone(cfg, f"CFG decode failed for {rec['va']}")
            local_pcs, req_edges, _callees, cmp_imms, _branches = cfg
            body_bytes = b"".join(
                bytes(next(md_strict.disasm(img[pc - lv9.BASE : pc - lv9.BASE + 4], pc)).bytes)
                for pc in sorted(local_pcs)
            )
            self.assertEqual(hashlib.sha256(body_bytes).hexdigest(), rec["body_sha256"])
            grade, clean_names, _rets, visited_cnt, _rsha = harness.replay_v9(
                md_strict, entry_va, va + size, rec["entry_witness"], local_pcs, req_edges, cmp_imms
            )
            if rec["entry_witness"].get("kind") == "prologue-cfg" and grade == "SPEC_READY":
                grade = "DECOMPILED_REPLAYED"
            expected_state = "SPEC_READY" if grade == "SPEC_READY" else "DECOMPILED"
            self.assertEqual(expected_state, rec["state"], f"State mismatch on {rec['va']}")
            if rec["state"] == "SPEC_READY":
                self.assertEqual(visited_cnt, len(local_pcs))
                self.assertGreaterEqual(len(clean_names), 2)


if __name__ == "__main__":
    unittest.main()
