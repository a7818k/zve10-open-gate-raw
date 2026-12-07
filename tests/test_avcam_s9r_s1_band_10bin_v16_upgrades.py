"""Slot-1 S9R VA-band (0x635c6000..0x63760000) 66 v16 10-binary ORIL & 4-KiB vtable upgrades (E3110)."""

from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import unittest

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import (
    UC_ARCH_ARM,
    UC_HOOK_CODE,
    UC_HOOK_MEM_WRITE,
    UC_MODE_THUMB,
    UC_PROT_ALL,
    UC_PROT_EXEC,
    UC_PROT_READ,
    UC_PROT_WRITE,
    Uc,
)
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP

from tests.test_avcam_s9r_s1_band_camcore_v15_upgrades import S1HarnessV15
from tests.test_avcam_s9r_s4_band_wide_ops_v9_upgrades import _find_tar_and_db
from tools.research import avcam_dashboard as dashboard
from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v2_specs as lv2
from tools.research import avcam_s9r_tag_v3_specs as tv3

REPO_ROOT = Path(__file__).resolve().parent.parent
MAP_DIR = REPO_ROOT / "docs" / "avcam-map"
S1_UPGRADES_4_LEDGER = MAP_DIR / "s1-band-upgrades-4.jsonl"
EVIDENCE_PATH = (
    REPO_ROOT
    / "docs"
    / "evidence"
    / "3110-avcam-9r-s1-band-v16-10bin-vmlinux-dmac-and-wide-vtables.md"
)

SLOT1_BAND_MIN = 0x635C6000
SLOT1_BAND_MAX = 0x63760000
KBASE = 0x60108000
AVCAM_NEG1_BX = 0x6367439F
VT4K_BX = 0x20600010
VT4K_RET0 = 0x20602010
VT4K_RET1 = 0x20604010
VT4K_NEG1 = 0x20606010

# Verbatim VDF +0x7d8/+0x7d0 wide-vtable dispatcher 0x637087e8..0x63708830 + leaf callees 0x63c9b5ea & 0x63c154f4:
VDF_WIDE_VT_0X637087E8_HEX = (
    "f8b504301e460f46144692f1faf63946224603685d683346a847054678b9"
    "236820462946d3f8d8379847236820460221d3f8d0379847034878440cf1"
    "67f62846f8bd00bfaf0d7d00"
)
LEAF_0X63C9B5EA_HEX = "40687047"
LEAF_0X63C154F4_HEX = "0fb4002004b07047"


def _parse_vmlinux_ksyms(ker: bytes) -> dict[str, int]:
    ksym: dict[str, int] = {}
    for off in range(0, len(ker) - 8, 4):
        v_va, n_va = struct.unpack_from("<2I", ker, off)
        if KBASE <= v_va < KBASE + len(ker) and KBASE + 0x200000 <= n_va < KBASE + len(ker) - 4:
            n_off = n_va - KBASE
            end = ker.find(b"\x00", n_off, n_off + 64)
            if end > n_off + 2:
                s = ker[n_off:end]
                if all(48 <= c <= 122 or c == 95 for c in s) and not (48 <= s[0] <= 57):
                    ksym[s.decode("ascii")] = v_va
    return ksym


class S1HarnessV16(S1HarnessV15):
    """10-binary Slot-1 S9R v16 VM: vmlinux.bin + dmac.ko + dma330.ko ORIL closure, .ko spinlock rollback, and 4-KiB vtables."""

    def __init__(self, tar_root: Path) -> None:
        self._dirty_ko: set[int] = set()
        super().__init__(tar_root)
        ker = (tar_root / "0700_part_image/dev/nflasha3_unpacked/vmlinux.bin").read_bytes()
        if 0x60100000 not in {b for b, _e, _p in self.mu.mem_regions()}:
            self.mu.mem_map(0x60100000, 0x00600000, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        self.mu.mem_write(KBASE, ker)
        ksym = _parse_vmlinux_ksyms(ker)

        ext_d: dict[str, int] = {}
        ext_r: dict[int, str] = {}
        known_k = dict(ksym)
        known_k.update(self.uipc_fns)
        dmac_raw = (tar_root / "0700_part_image/dev/nflasha3_unpacked/initrd.img_unpacked/kmod/dmac.ko").read_bytes()
        dma330_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/dma330.ko").read_bytes()
        dmac_fns, _, _ = lv2.LinkedHarnessV2._load_ko(self.mu, dmac_raw, 0x00C00000, 0x00C80000, ext_d, ext_r, known_k)
        known_k.update(dmac_fns)
        dma330_fns, _, _ = lv2.LinkedHarnessV2._load_ko(self.mu, dma330_raw, 0x00C40000, 0x00C84000, ext_d, ext_r, known_k)
        known_k.update(dma330_fns)
        self.mu.mem_write(0x00C80000, struct.pack("<2I", 0xE3A00000, 0xE12FFF1E) * 0x800)

        for off, sym_nm in (
            (0x2C4, "tmonitor_write"),
            (0x2F4, "dmac_mem_transfer_async"),
            (0x314, "dma330_mem_transfer_async"),
            (0x320, "tmonitor_start"),
            (0x324, "tmonitor_stop"),
            (0x328, "tmonitor_dump"),
        ):
            self.mu.mem_write(0x635C60D8 + off, struct.pack("<I", known_k[sym_nm]))

        self.vt_bx_blob = struct.pack("<I", tv3.AVCAM_BX_LR) * 1024
        self.mu.mem_write(0x00060000, self.vt_bx_blob)

        ita_hdr = struct.pack("<4I", 0, 0, 0x644E5CE8, 0)
        for vt_va, fn_cb in (
            (VT4K_BX, tv3.AVCAM_BX_LR),
            (VT4K_RET0, tv3.AVCAM_RET0_BX),
            (VT4K_RET1, self.avcam_ret1_cb),
            (VT4K_NEG1, AVCAM_NEG1_BX),
        ):
            blob = ita_hdr + struct.pack("<I", fn_cb) * 1020
            self.mu.mem_write(vt_va - 16, blob)
            pg_vt = (vt_va - 16) & ~0xFFF
            self.tracked_boot_pages[pg_vt] = bytes(self.mu.mem_read(pg_vt, 0x1000))

        for pg in range(0x60100000, 0x60700000, 0x1000):
            raw_pg = bytes(self.mu.mem_read(pg, 0x1000))
            if raw_pg != self.zero_page:
                self.tracked_boot_pages[pg] = raw_pg
        for pg in range(0x00C00000, 0x00C90000, 0x1000):
            raw_pg = bytes(self.mu.mem_read(pg, 0x1000))
            if raw_pg != self.zero_page:
                self.tracked_boot_pages[pg] = raw_pg

        def _mark_kern_dirty(_u, _acc, addr: int, sz: int, _val: int, _d: object) -> None:
            lo = addr & ~0xFFF
            hi = ((addr + max(sz, 1) - 1) & ~0xFFF) + 0x1000
            for pg in range(lo, hi, 0x1000):
                self.dirty_pages.add(pg)

        def _mark_ko_dirty(_u, _acc, addr: int, sz: int, _val: int, _d: object) -> None:
            lo = addr & ~0xFFF
            hi = ((addr + max(sz, 1) - 1) & ~0xFFF) + 0x1000
            for pg in range(lo, hi, 0x1000):
                if 0x00100000 <= pg < 0x00890000 and not (0x00218000 <= pg < 0x00220000):
                    self._dirty_ko.add(pg)

        self.mu.hook_add(UC_HOOK_MEM_WRITE, _mark_kern_dirty, begin=0x60100000, end=0x606FFFFF)
        self.mu.hook_add(UC_HOOK_MEM_WRITE, _mark_kern_dirty, begin=0x00C00000, end=0x00C8FFFF)
        self.mu.hook_add(UC_HOOK_MEM_WRITE, _mark_ko_dirty, begin=0x00100000, end=0x0088FFFF)
        self.dirty_pages.clear()
        self._dirty_ko.clear()
        self._dirty_rw.clear()
        self._dirty_m7.clear()

    def restore_guest_dirty_fast(self) -> None:
        super().restore_guest_dirty_fast()
        if self._dirty_ko:
            for pg in self._dirty_ko:
                if pg in self.tracked_boot_pages:
                    self.mu.mem_write(pg, self.tracked_boot_pages[pg])
                elif 0x00100000 <= pg < 0x00200000:
                    off = pg - 0x00100000
                    self.mu.mem_write(pg, self.mod_snap[off : off + 0x1000])
                elif 0x00200000 <= pg < 0x00890000:
                    off = pg - 0x00200000
                    self.mu.mem_write(pg, self.low_ram_snap[off : off + 0x1000])
            self._dirty_ko.clear()


class OfflineS9RS1Band10BinV16UpgradesTests(unittest.TestCase):
    """Offline CI checks for s1-band-upgrades-4.jsonl and verbatim +0x7d8 VDF wide-vtable replay."""

    def test_s1_band_upgrades_4_ledger_is_valid_sorted_and_disjoint(self) -> None:
        self.assertTrue(S1_UPGRADES_4_LEDGER.is_file())
        self.assertTrue(EVIDENCE_PATH.is_file())

        shards = dashboard.load_shards(MAP_DIR)
        dashboard.validate(shards, dashboard.load_denominators(MAP_DIR))
        fn = shards["9R"]["functions"]
        self.assertEqual(fn["total"], 56782)
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], 56782)
        self.assertTrue(any("E3110" in n for n in shards["9R"]["notes"]))

        rows = leaf_specs.read_ledger(S1_UPGRADES_4_LEDGER)
        self.assertEqual(len(rows), 66)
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
            if p.name == S1_UPGRADES_4_LEDGER.name:
                continue
            for rec in leaf_specs.read_ledger(p):
                other_up_vas.add(int(rec["va"], 16))
        self.assertEqual(set(vas) & other_up_vas, set())

    def test_verbatim_vdf_wide_vtable_0x637087e8_in_unicorn(self) -> None:
        """Execute verbatim 0x637087e8 (+0x7d8 / +0x7d0 wide vtable slots) across both arms in Unicorn."""
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x63700000, 0x10000, UC_PROT_ALL)
        mu.mem_map(0x63C10000, 0x10000, UC_PROT_ALL)
        mu.mem_map(0x63C90000, 0x10000, UC_PROT_ALL)
        mu.mem_map(0x20000000, 0x40000, UC_PROT_ALL)

        mu.mem_write(0x637087E8, bytes.fromhex(VDF_WIDE_VT_0X637087E8_HEX))
        mu.mem_write(0x63C9B5EA, bytes.fromhex(LEAF_0X63C9B5EA_HEX))
        mu.mem_write(0x63C154F4, bytes.fromhex(LEAF_0X63C154F4_HEX))
        # Genuine Thumb stubs at 0x63709000 (movs r0, #0; bx lr) and 0x63709004 (movs r0, #5; bx lr)
        mu.mem_write(0x63709000, bytes.fromhex("0020704705207047"))

        obj0 = 0x20010000
        inner = 0x20011000
        obj2 = 0x20020000
        vt_ok = 0x20030000
        vt_err = 0x20032000
        mu.mem_write(obj0 + 8, struct.pack("<I", inner))
        mu.mem_write(obj2, struct.pack("<I", vt_ok))
        mu.mem_write(vt_ok + 4, struct.pack("<I", 0x63709001))
        mu.mem_write(vt_ok + 0x7D0, struct.pack("<I", 0x63709001))
        mu.mem_write(vt_ok + 0x7D8, struct.pack("<I", 0x63709001))
        mu.mem_write(vt_err + 4, struct.pack("<I", 0x63709005))

        visited: set[int] = set()
        stop_va = 0x2003F000
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, addr, _sz, _d: visited.add(addr) if 0x637087E8 <= addr <= 0x63708828 else None,
        )

        # Arm 1: inner vslot +4 returns 0 -> invokes +0x7d8 and +0x7d0 on obj2, returns 0
        mu.mem_write(inner, struct.pack("<I", vt_ok))
        mu.reg_write(UC_ARM_REG_SP, 0x2003E000)
        mu.reg_write(UC_ARM_REG_LR, stop_va | 1)
        mu.reg_write(UC_ARM_REG_R0, obj0)
        mu.reg_write(UC_ARM_REG_R1, 1)
        mu.reg_write(UC_ARM_REG_R2, obj2)
        mu.reg_write(UC_ARM_REG_R3, 2)
        mu.emu_start(0x637087E8 | 1, stop_va, count=200)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)

        # Arm 2: inner vslot +4 returns 5 -> takes cbnz shortcut, returns 5
        mu.mem_write(inner, struct.pack("<I", vt_err))
        mu.reg_write(UC_ARM_REG_SP, 0x2003E000)
        mu.reg_write(UC_ARM_REG_LR, stop_va | 1)
        mu.reg_write(UC_ARM_REG_R0, obj0)
        mu.reg_write(UC_ARM_REG_R1, 1)
        mu.reg_write(UC_ARM_REG_R2, obj2)
        mu.reg_write(UC_ARM_REG_R3, 2)
        mu.emu_start(0x637087E8 | 1, stop_va, count=200)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 5)
        self.assertEqual(len(visited), 29)


class LiveS9RS1Band10BinV16UpgradesTests(unittest.TestCase):
    """Live 10-binary Unicorn cold-replay verification of all 66 s1-band-upgrades-4.jsonl contracts."""

    def test_live_all_66_s1_band_v16_upgrades(self) -> None:
        found = _find_tar_and_db()
        if found is None:
            self.skipTest("Local extracted firmware / avcam_map.sqlite not present")
        tar_root, db_path = found

        harness = S1HarnessV16(tar_root)
        self.assertEqual(
            hashlib.sha256(harness.img).hexdigest(),
            "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e",
        )
        md_strict = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md_strict.detail = True

        rows = leaf_specs.read_ledger(S1_UPGRADES_4_LEDGER)
        self.assertEqual(len(rows), 66)
        for rec in rows:
            self.assertTrue(harness.verify_spec_record(rec, md_strict), f"Verification failed on {rec['va']}")


if __name__ == "__main__":
    unittest.main()
