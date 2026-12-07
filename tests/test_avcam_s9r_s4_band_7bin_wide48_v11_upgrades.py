"""7-Binary dmm.ko + 48-KiB wide object extents + lvl1-ones & small-count container verification of 42 Slot-4 S9R upgrades (E6019)."""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import struct
import unittest
from unittest import mock

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from elftools.elf import elffile
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, Uc, UcError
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
from tools.research import avcam_linked_v2_specs as lv2
from tools.research import avcam_linked_v3_specs as lv3
from tools.research import avcam_linked_v4_specs as lv4

REPO_ROOT = Path(__file__).resolve().parent.parent
MAP_DIR = REPO_ROOT / "docs" / "avcam-map"
SHARD_9R_PATH = MAP_DIR / "shards" / "S9R_residue.json"
UPGRADES_8_PATH = MAP_DIR / "s4-band-upgrades-8.jsonl"

VT_ITA_BX = 0x20320100
VT_ITA_RET0 = 0x20322100
VT_ITA_RET1 = 0x20324100
TINFO_OBJ = 0x20326000
POOL_ARENA_VA = 0x20800000
POOL_ARENA_SZ = 0x80000
DMM_BASE_VA = 0x00900000
DMM_EXT_BASE = 0x001F2000

# Verbatim 24-byte instruction slice from av-cam.bin (90d515cf...) at VA 0x63cd614c..0x63cd6164:
# Two-hop byte flag getter (`ldr r3, [r0, #0x1c]; ldrb r0, [r3]; bx lr`) + setters/booleanizer at +0x1c / +0x20.
TWO_HOP_FLAG_ACCESSORS_0X63CD614C_HEX = "c36918787047c161704701627047006a003818bf01207047"

EXTRA_OSAL_INIT_EXTS_V11 = frozenset({
    "__mutex_do_init",
    "__rt_mutex_init",
    "_mutex_lock",
    "_mutex_unlock",
    "__migrate_disable",
    "__migrate_enable",
    "create_proc_entry",
    "proc_mkdir",
    "remove_proc_entry",
    "free_pages",
    "udif_cdev_register",
    "udif_cdev_unregister",
    "udif_driver_register",
    "udif_driver_unregister",
    "osal_create_waitable_thread",
    "kthread_create_on_node",
    "kthread_bind",
    "preempt_schedule",
    "schedule",
})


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


def _discover_kmod_rw_ranges(tar_root: Path) -> list[tuple[int, int]]:
    kmod = tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod"
    ranges: list[tuple[int, int]] = []
    for ko_path, base_va in [
        (kmod / "osal_uipc.ko", 0x00100000),
        (kmod / "utimer.ko", 0x00120000),
        (kmod / "backup.ko", 0x00150000),
    ]:
        if not ko_path.is_file():
            continue
        elf = elffile.ELFFile(io.BytesIO(ko_path.read_bytes()))
        cur = base_va
        for sec in elf.iter_sections():
            flags = sec["sh_flags"]
            if flags & 2:
                al = max(sec["sh_addralign"], 4)
                cur = (cur + al - 1) & ~(al - 1)
                sz = max(sec["sh_size"], 4)
                if (flags & 1) and not (flags & 4) and sec.name in (".data", ".bss"):
                    ranges.append((cur, cur + sz))
                cur += sz
    return ranges


def _in_kmod_rw(addr: int, rw_ranges: list[tuple[int, int]]) -> bool:
    for lo, hi in rw_ranges:
        if lo <= addr < hi:
            return True
    return False


def _load_ko_reloc(
    mu: Uc,
    ko_bytes: bytes,
    base_va: int,
    ext_base: int,
    ext_map: dict[str, int],
    ext_rev: dict[int, str],
    known_syms: dict[str, int],
) -> dict[str, int]:
    elf = elffile.ELFFile(io.BytesIO(ko_bytes))
    sec_bases: dict[int, int] = {}
    cur = base_va
    for idx, sec in enumerate(elf.iter_sections()):
        if sec["sh_flags"] & 2:
            al = max(sec["sh_addralign"], 4)
            cur = (cur + al - 1) & ~(al - 1)
            sec_bases[idx] = cur
            sz = max(sec["sh_size"], 4)
            if sec["sh_type"] != "SHT_NOBITS":
                mu.mem_write(cur, sec.data())
            else:
                mu.mem_write(cur, b"\x00" * sz)
            cur += sz

    symtab = elf.get_section_by_name(".symtab")
    sym_addrs: dict[int, int] = {}
    exported: dict[str, int] = {}
    for s_idx, sym in enumerate(symtab.iter_symbols()):
        shndx = sym["st_shndx"]
        nm = sym.name
        if isinstance(shndx, int) and shndx in sec_bases:
            va = sec_bases[shndx] + sym["st_value"]
            if nm:
                exported[nm] = va
            sym_addrs[s_idx] = va
        elif shndx == "SHN_UNDEF" and nm:
            if nm in known_syms:
                sym_addrs[s_idx] = known_syms[nm]
            else:
                if nm not in ext_map:
                    slot_va = ext_base + 4 * len(ext_map)
                    ext_map[nm] = slot_va
                    ext_rev[slot_va] = nm
                    mu.mem_write(slot_va, struct.pack("<I", 0xE12FFF1E))
                sym_addrs[s_idx] = ext_map[nm]

    for sec in elf.iter_sections():
        if sec["sh_type"] != "SHT_REL":
            continue
        target_idx = sec["sh_info"]
        if target_idx not in sec_bases:
            continue
        t_base = sec_bases[target_idx]
        for rel in sec.iter_relocations():
            r_off = t_base + rel["r_offset"]
            r_type = rel["r_info_type"]
            s_va = sym_addrs.get(rel["r_info_sym"], 0)
            if s_va == 0:
                continue
            orig = struct.unpack("<I", mu.mem_read(r_off, 4))[0]
            if r_type == 2:
                mu.mem_write(r_off, struct.pack("<I", (s_va + orig) & 0xFFFFFFFF))
            elif r_type in (28, 29):
                addend = orig & 0x00FFFFFF
                if addend & 0x00800000:
                    addend -= 0x01000000
                disp = ((s_va - (r_off + 8)) // 4) + addend
                patched = (orig & 0xFF000000) | (disp & 0x00FFFFFF)
                mu.mem_write(r_off, struct.pack("<I", patched))
            elif r_type == 42:
                addend = orig & 0x7FFFFFFF
                if addend & 0x40000000:
                    addend -= 0x80000000
                val = (s_va + addend - r_off) & 0x7FFFFFFF
                mu.mem_write(r_off, struct.pack("<I", (orig & 0x80000000) | val))
            elif r_type in (43, 44):
                imm16 = ((orig >> 4) & 0xF000) | (orig & 0xFFF)
                if imm16 & 0x8000:
                    imm16 -= 0x10000
                full = (s_va + imm16) & 0xFFFFFFFF
                part = (full >> 16) if r_type == 44 else (full & 0xFFFF)
                patched = (orig & 0xFFF0F000) | ((part & 0xF000) << 4) | (part & 0xFFF)
                mu.mem_write(r_off, struct.pack("<I", patched))
    return exported


def _pack_val(sz: int, val: int) -> bytes:
    if sz == 1:
        return struct.pack("<B", val & 0xFF)
    if sz == 2:
        return struct.pack("<H", val & 0xFFFF)
    return struct.pack("<I", val & 0xFFFFFFFF)


def _decode_row_cfg(book: lv3.WitnessBookV3, va: int, entry_va: int, size: int):
    if entry_va != va:
        cfg_f = lv2.decode_local_cfg_v2(book.img, book.md_strict, entry_va, va + size, max_insns=2800)
        if cfg_f is not None and va in cfg_f[0]:
            return cfg_f
    res = lv4.resolve_and_decode_v4(book, va, size)
    if res is not None:
        return res[2]
    return lv2.decode_local_cfg_v2(book.img, book.md_strict, va, va + size, max_insns=2800)


def _setup_mode_v11(
    mu: Uc,
    h: lv4.LinkedHarnessV4,
    mode: int,
    zero_8k: bytes,
    vec_8k: bytes,
    seq_8k: bytes,
    tmpl_lvl4: bytes,
    tmpl_lvl5: bytes,
    u16_ones_8k: bytes,
    bytes1_8k: bytes,
    ones_8k: bytes,
    small_cnt1_8k: bytes,
    small_cnt0_8k: bytes,
    vt_ret0_8k: bytes,
    vt_ret1_8k: bytes,
    lf_one: bool,
    r0: int,
    vp: int,
    poly_vt: int,
) -> None:
    p0, p1, p2, p3 = h.p0, h.p1, h.p2, h.p3

    def write_wide_objs(tile_8k: bytes) -> None:
        for b in (p0, p1, p2, p3):
            mu.mem_write(b - 0x4000, tile_8k)
            mu.mem_write(b + 0x4000, tile_8k)

    if mode == 10:
        write_wide_objs(h.tmpl_low1)
        mu.mem_write(h.low_lvl1 - 0x4000, bytes1_8k)
        mu.mem_write(h.low_lvl2 - 0x4000, bytes1_8k)
        mu.mem_write(h.low_leaf - 0x4000, bytes1_8k)
        if vp and 0x20000000 <= r0 < 0x20100000:
            mu.mem_write(r0, struct.pack("<I", vp))
        return
    if mode == 11:
        write_wide_objs(h.tmpl_low1)
        mu.mem_write(h.low_lvl1 - 0x4000, ones_8k)
        mu.mem_write(h.low_lvl2 - 0x4000, ones_8k)
        mu.mem_write(h.low_leaf - 0x4000, ones_8k)
        if vp and 0x20000000 <= r0 < 0x20100000:
            mu.mem_write(r0, struct.pack("<I", vp))
        return
    if mode in (12, 13):
        write_wide_objs(small_cnt1_8k if mode == 12 else small_cnt0_8k)
        mu.mem_write(h.low_lvl1 - 0x4000, zero_8k)
        mu.mem_write(h.low_lvl2 - 0x4000, zero_8k)
        mu.mem_write(h.low_leaf - 0x4000, h.leaf_one if lf_one else zero_8k)
        if poly_vt:
            vt_b = struct.pack("<I", poly_vt)
            for b in (p0, p1, p2, p3):
                mu.mem_write(b, vt_b)
        return
    if mode == 9:
        write_wide_objs(h.tmpl_low1)
        for b in (p0, p1, p2, p3):
            mu.mem_write(b + 4, struct.pack("<4I", 6, 0, 2, 0))
        mu.mem_write(h.low_lvl1 - 0x4000, h.tmpl_low2)
        mu.mem_write(h.low_lvl1 + 8, struct.pack("<I", 64))
        mu.mem_write(h.low_lvl2 - 0x4000, h.tmpl_low3)
        mu.mem_write(h.low_leaf - 0x4000, tmpl_lvl4)
        mu.mem_write(0x00040000, tmpl_lvl5)
        mu.mem_write(0x00050000, h.leaf_one if lf_one else zero_8k)
        eff_vt = poly_vt if poly_vt else VT_ITA_BX
        vt_b = struct.pack("<I", eff_vt)
        for b in (p0, p1, p2, p3, h.low_leaf, 0x00044000, 0x00054000):
            mu.mem_write(b, vt_b)
        if vp and 0x20000000 <= r0 < 0x20100000:
            mu.mem_write(r0, struct.pack("<I", vp))
        return
    if mode == 6:
        write_wide_objs(h.tmpl_low1)
        mu.mem_write(h.low_lvl1 - 0x4000, h.tmpl_low2)
        mu.mem_write(h.low_lvl2 - 0x4000, bytes1_8k)
        mu.mem_write(h.low_leaf - 0x4000, bytes1_8k)
    elif mode == 7:
        write_wide_objs(h.tmpl_low1)
        mu.mem_write(h.low_lvl1 - 0x4000, vt_ret0_8k)
        mu.mem_write(h.low_lvl2 - 0x4000, zero_8k)
        mu.mem_write(h.low_leaf - 0x4000, h.leaf_one if lf_one else zero_8k)
    elif mode == 8:
        write_wide_objs(h.tmpl_low1)
        mu.mem_write(h.low_lvl1 - 0x4000, vt_ret1_8k)
        mu.mem_write(h.low_lvl2 - 0x4000, bytes1_8k)
        mu.mem_write(h.low_leaf - 0x4000, h.leaf_one)
    elif mode == 5:
        write_wide_objs(h.tmpl_low1)
        mu.mem_write(h.low_lvl1 - 0x4000, h.tmpl_low2)
        mu.mem_write(h.low_lvl2 - 0x4000, u16_ones_8k)
        mu.mem_write(h.low_leaf - 0x4000, u16_ones_8k)
        if vp:
            if 0x20000000 <= r0 < 0x20100000:
                mu.mem_write(r0, struct.pack("<I", vp))
            mu.mem_write(h.low_lvl1, struct.pack("<I", vp))
    elif mode == 0:
        write_wide_objs(h.tmpl_low1)
        mu.mem_write(h.low_lvl1 - 0x4000, h.tmpl_low2)
        mu.mem_write(h.low_lvl2 - 0x4000, h.tmpl_low3)
        mu.mem_write(h.low_leaf - 0x4000, h.leaf_one if lf_one else h.zero_low_leaf)
    elif mode == 1:
        write_wide_objs(zero_8k)
        mu.mem_write(h.low_lvl1 - 0x4000, zero_8k)
        mu.mem_write(h.low_lvl2 - 0x4000, zero_8k)
        mu.mem_write(h.low_leaf - 0x4000, h.zero_low_leaf)
    elif mode == 2:
        write_wide_objs(vec_8k)
        mu.mem_write(h.low_lvl1 - 0x4000, zero_8k)
        mu.mem_write(h.low_lvl2 - 0x4000, zero_8k)
        mu.mem_write(h.low_leaf - 0x4000, h.zero_low_leaf)
    elif mode == 3:
        write_wide_objs(vec_8k)
        mu.mem_write(h.low_lvl1 - 0x4000, seq_8k)
        mu.mem_write(h.low_lvl2 - 0x4000, seq_8k)
        mu.mem_write(h.low_leaf - 0x4000, h.leaf_one if lf_one else h.zero_low_leaf)
    else:
        write_wide_objs(h.tmpl_low1)
        mu.mem_write(h.low_lvl1 - 0x4000, h.tmpl_low2)
        mu.mem_write(h.low_lvl2 - 0x4000, h.tmpl_low3)
        mu.mem_write(h.low_leaf - 0x4000, tmpl_lvl4)
        mu.mem_write(0x00040000, tmpl_lvl5)
        mu.mem_write(0x00050000, h.leaf_one if lf_one else zero_8k)

    if vp and mode not in (5, 6, 7, 8):
        if 0x20000000 <= r0 < 0x20100000:
            mu.mem_write(r0, struct.pack("<I", vp))
            if mode in (1, 2, 3):
                mu.mem_write(r0 + 4, struct.pack("<I", h.low_lvl1))
                mu.mem_write(r0 + 8, struct.pack("<I", h.low_lvl1))
        mu.mem_write(h.low_lvl1, struct.pack("<I", vp))
    if poly_vt and mode not in (7, 8):
        vt_b = struct.pack("<I", poly_vt)
        for b in (p0, p1, p2, p3, h.low_lvl1, h.low_lvl2, h.low_leaf, 0x00044000, 0x00054000):
            mu.mem_write(b, vt_b)
        if vp and 0x20000000 <= r0 < 0x20100000:
            mu.mem_write(r0, struct.pack("<I", vp))
    elif vp and mode in (6, 7, 8):
        if 0x20000000 <= r0 < 0x20100000:
            mu.mem_write(r0, struct.pack("<I", vp))


class OfflineS9RS4Band7BinWide48V11Tests(unittest.TestCase):
    """Offline CI validation for s4-band-upgrades-8.jsonl and verbatim 0x63cd614c two-hop byte/word accessors."""

    def test_s4_band_7bin_wide48_v11_ledger_valid_sorted_disjoint_and_counted(self) -> None:
        self.assertTrue(UPGRADES_8_PATH.is_file())
        u8 = [json.loads(ln) for ln in UPGRADES_8_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(u8), 42)

        prior_spec_vas: set[int] = set()
        prior_dec_vas: set[int] = set()
        for p in sorted(MAP_DIR.glob("*.jsonl")):
            if p.name == UPGRADES_8_PATH.name:
                continue
            is_upg = "upgrades" in p.name
            for ln in p.read_text(encoding="utf-8").splitlines():
                if not ln.strip():
                    continue
                r = json.loads(ln)
                if not isinstance(r, dict) or "va" not in r:
                    continue
                va = int(r["va"], 16) if isinstance(r["va"], str) else r["va"]
                if is_upg or r.get("state") == "SPEC_READY":
                    prior_spec_vas.add(va)
                elif r.get("state") == "DECOMPILED":
                    prior_dec_vas.add(va)

        last_va = -1
        for r in u8:
            va = int(r["va"], 16)
            self.assertEqual(va & 1, 0)
            self.assertGreater(va, last_va)
            last_va = va
            self.assertGreaterEqual(va, 0x63AA0000)
            self.assertLess(va, 0x63C40000)
            self.assertEqual(r["from_state"], "DECOMPILED")
            self.assertEqual(r["state"], "SPEC_READY")
            self.assertEqual(r["roles"], {"s4_band_7bin_wide48_container_upgrade": ["E6019"]})
            self.assertEqual(r["visited_insns"], r["body_insns"])
            self.assertGreaterEqual(len(r["winning_runs"]), 2)
            self.assertEqual(len(r["receipt_sha256"]), 64)
            self.assertNotIn(va, prior_spec_vas)
            self.assertIn(va, prior_dec_vas)

        s9r = json.loads(SHARD_9R_PATH.read_text(encoding="utf-8"))
        fn = s9r["functions"]
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], fn["total"])
        self.assertTrue(any("E6019" in n for n in s9r["notes"]))

    def test_verbatim_two_hop_flag_accessors_0x63cd614c_in_unicorn(self) -> None:
        blob = bytes.fromhex(TWO_HOP_FLAG_ACCESSORS_0X63CD614C_HEX)
        self.assertEqual(len(blob), 24)
        insns = list(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(blob, 0x63CD614C))
        self.assertEqual(insns[0].mnemonic, "ldr")

        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x63CD6000, 0x1000)
        mu.mem_map(0x20000000, 0x1000)
        ret_va = 0x63CD6FF0
        mu.mem_write(0x63CD614C, blob)
        mu.mem_write(ret_va, b"\x70\x47")

        outer, inner = 0x20000100, 0x20000200
        mu.mem_write(outer + 0x1C, struct.pack("<I", inner))

        for flag_b in (0, 1):
            mu.mem_write(inner, bytes([flag_b]))
            mu.reg_write(UC_ARM_REG_R0, outer)
            mu.reg_write(UC_ARM_REG_LR, ret_va | 1)
            mu.emu_start(0x63CD614C | 1, ret_va)
            self.assertEqual(mu.reg_read(UC_ARM_REG_R0), flag_b)

    def test_live_suite_skips_cleanly_without_firmware(self) -> None:
        with mock.patch.dict(os.environ, {"AVCAM_BIN": "__missing__"}):
            self.assertIsNone(_find_tar_and_db())
            with self.assertRaises(unittest.SkipTest):
                LinkedS9RS4Band7BinWide48V11Tests.setUpClass()


class LinkedS9RS4Band7BinWide48V11Tests(unittest.TestCase):
    """Live 7-binary (incl. dmm.ko) + 48-KiB wide-object + container re-verification of all 42 E6019 upgrades."""

    _orig_exts: frozenset[str] | None = None
    harness: lv4.LinkedHarnessV4 | None = None
    book: lv3.WitnessBookV3 | None = None
    uipc_fns: dict[str, int] = {}
    kmod_rw_ranges: list[tuple[int, int]] = []
    force_osal_tmout: list[bool] = [False]
    mod_s0: bytes = b""
    low_s0: bytes = b""
    km_s0: int = 0
    mod_s1: bytes = b""
    low_s1: bytes = b""
    km_s1: int = 0
    avcam_bx_cb: int = 0
    avcam_ret0_cb: int = 0
    avcam_ret1_cb: int = 0
    vt_ret0_8k: bytes = b""
    vt_ret1_8k: bytes = b""
    vt_arena_bytes: bytes = b""
    pool_singleton: int = 0
    pool_desc_va: int = 0
    pool_hdr_oom: bytes = b""
    pool_desc_oom: bytes = b""
    pool_hdr_live: bytes = b""
    pool_desc_live: bytes = b""
    pool_arena_clean: bytes = b""
    has_dmm: bool = False
    dmm_direct_va: int = 0
    dmm_snap: bytes = b""

    @classmethod
    def setUpClass(cls) -> None:
        found = _find_tar_and_db()
        if found is None:
            raise unittest.SkipTest("Local extracted ILCE-6400 2.00 firmware or avcam_map.sqlite not present")
        tar_root, db_path = found
        cls._orig_exts = lv2.ALLOWED_KERNEL_EXTS_V2
        full_exts = frozenset(set(cls._orig_exts) | set(EXTRA_OSAL_INIT_EXTS_V11))
        lv2.ALLOWED_KERNEL_EXTS_V2 = full_exts
        cls.kmod_rw_ranges = _discover_kmod_rw_ranges(tar_root)
        cls.force_osal_tmout = [False]

        full_sorted = sorted(full_exts)
        rt_slot = 0x001F0000 + 4 * full_sorted.index("__rt_mutex_init")
        ffz_slot = 0x001F0000 + 4 * full_sorted.index("_find_first_zero_bit_le")

        class _S0(lv4.LinkedHarnessV4):
            def _boot_call(self, fn_va: int, *args) -> None:
                if fn_va < 0x00118000:
                    hk = self.mu.hook_add(UC_HOOK_CODE, lambda u, _a, _s, _d: u.emu_stop(), begin=rt_slot, end=rt_slot)
                    try:
                        super()._boot_call(fn_va, *args)
                    finally:
                        self.mu.hook_del(hk)
                else:
                    super()._boot_call(fn_va, *args)

        h0 = _S0(tar_root)
        cls.mod_s0 = bytes(h0.mu.mem_read(0x00100000, 0x100000))
        b_s0 = bytearray(h0.mu.mem_read(0x00200000, 0x690000))
        for off_pg in range(0, 0x20000, 0x2000):
            struct.pack_into("<II", b_s0, off_pg + 8, 0x70000000, h0.tasks)
        cls.low_s0 = bytes(b_s0)
        cls.km_s0 = h0.km_boot
        del h0

        h = lv4.LinkedHarnessV4(tar_root)

        def on_multi_ffz_safe(u: Uc, _a: int, _s: int, _d: object) -> None:
            p = u.reg_read(UC_ARM_REG_R0)
            nbits = min(u.reg_read(UC_ARM_REG_R1), 4096)
            res_bit = nbits
            if nbits > 0:
                try:
                    buf = bytes(u.mem_read(p, (nbits + 7) // 8))
                    for bi, bv in enumerate(buf):
                        if bv != 0xFF:
                            for b in range(8):
                                idx = bi * 8 + b
                                if idx < nbits and not ((bv >> b) & 1):
                                    res_bit = idx
                                    break
                            break
                except UcError:
                    res_bit = 0
            u.reg_write(UC_ARM_REG_R0, res_bit)
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

        h.mu.hook_add(UC_HOOK_CODE, on_multi_ffz_safe, begin=ffz_slot, end=ffz_slot)

        tmout_slots = {
            0x001F0000 + 4 * full_sorted.index(sym_nm): sym_nm
            for sym_nm in ("down_interruptible", "down_timeout", "wait_for_completion_timeout", "wait_for_completion_interruptible_timeout")
            if sym_nm in full_sorted
        }
        if tmout_slots:
            def on_osal_wait_tmout(u: Uc, a: int, _s: int, _d: object) -> None:
                if not cls.force_osal_tmout[0]:
                    return
                nm = tmout_slots.get(a)
                if nm is None:
                    return
                rv = 0 if "completion" in nm else 0xFFFFFFFC
                u.reg_write(UC_ARM_REG_R0, rv)
                u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

            h.mu.hook_add(UC_HOOK_CODE, on_osal_wait_tmout, begin=min(tmout_slots), end=max(tmout_slots))

        for sp_pg in range(0x00200000, 0x00220000, 0x2000):
            h.mu.mem_write(sp_pg + 8, struct.pack("<II", 0x70000000, h.tasks))
        h.sp_init = 0x0021FE00

        off_bx = h.img.find(b"\x70\x47")
        while off_bx >= 0 and off_bx % 2 != 0:
            off_bx = h.img.find(b"\x70\x47", off_bx + 1)
        cls.avcam_bx_cb = (lv4.BASE + off_bx) | 1

        off_ret0 = h.img.find(b"\x00\x20\x70\x47")
        while off_ret0 >= 0 and off_ret0 % 2 != 0:
            off_ret0 = h.img.find(b"\x00\x20\x70\x47", off_ret0 + 1)
        cls.avcam_ret0_cb = (lv4.BASE + off_ret0) | 1

        off_ret1 = h.img.find(b"\x01\x20\x70\x47")
        while off_ret1 >= 0 and off_ret1 % 2 != 0:
            off_ret1 = h.img.find(b"\x01\x20\x70\x47", off_ret1 + 1)
        cls.avcam_ret1_cb = (lv4.BASE + off_ret1) | 1 if off_ret1 >= 0 else cls.avcam_ret0_cb

        vt_bx_8k = struct.pack("<2048I", *([cls.avcam_bx_cb] * 2048))
        cls.vt_ret0_8k = struct.pack("<2048I", *([cls.avcam_ret0_cb] * 2048))
        cls.vt_ret1_8k = struct.pack("<2048I", *([cls.avcam_ret1_cb] * 2048))
        vt_arena = bytearray(0x6400)
        vt_arena[0x0000:0x2000] = vt_bx_8k
        vt_arena[0x2000:0x4000] = cls.vt_ret0_8k
        vt_arena[0x4000:0x6000] = cls.vt_ret1_8k
        for vt_off in (0x0100, 0x2100, 0x4100):
            struct.pack_into("<4I", vt_arena, vt_off - 16, 0, 0, 0, TINFO_OBJ)
        struct.pack_into("<8I", vt_arena, 0x6000, VT_ITA_RET0, 0x63E3757C, 0, 0, 0, 0, 0, 0)
        cls.vt_arena_bytes = bytes(vt_arena)
        h.mu.mem_write(0x20320000, cls.vt_arena_bytes)

        kmod = tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod"
        elf = elffile.ELFFile(io.BytesIO((kmod / "osal_uipc.ko").read_bytes()))
        sec_bases, cur = {}, 0x00100000
        for i, sec in enumerate(elf.iter_sections()):
            if sec["sh_flags"] & 2:
                al = max(sec["sh_addralign"], 4)
                cur = (cur + al - 1) & ~(al - 1)
                sec_bases[i] = cur
                cur += max(sec["sh_size"], 4)
        symtab = elf.get_section_by_name(".symtab")
        cls.uipc_fns = {
            s.name: sec_bases[s["st_shndx"]] + s["st_value"]
            for s in symtab.iter_symbols()
            if s.name and isinstance(s["st_shndx"], int) and s["st_shndx"] in sec_bases
        }

        h.uipc_reg = 0x00380000
        cls._call_arm(h, cls.uipc_fns["k_osal_init"])
        h.uipc_reg = 0x00300000

        h.stub_hits.clear()
        h.unhandled_ext_hits.clear()
        h.mu.reg_write(UC_ARM_REG_CPSR, 0x13)
        h.mu.reg_write(UC_ARM_REG_C13_C0_3, h.threads)
        h.mu.reg_write(UC_ARM_REG_SP, h.sp_init)
        h.mu.reg_write(UC_ARM_REG_LR, h.ret_base | 1)
        h.mu.emu_start(0x63AA205C | 1, h.ret_base, count=120_000)

        h.rw_snap = bytes(h.mu.mem_read(lv4.CODE_END, 0x64A00000 - lv4.CODE_END))
        h.mu.mem_write(lv4.CODE_END | 0x80000000, h.rw_snap)
        cls.mod_s1 = bytes(h.mu.mem_read(0x00100000, 0x100000))
        cls.low_s1 = bytes(h.mu.mem_read(0x00200000, 0x690000))
        cls.km_s1 = h.kmalloc_cur[0]
        h.mod_snap = cls.mod_s1
        h.low_ram_snap = cls.low_s1
        h.km_boot = cls.km_s1

        cls.pool_singleton = cls._call_arm(h, 0x63BCACE0 | 1)
        lit_r6 = struct.unpack_from("<I", h.img, ((0x63BCACF2 + 4) & ~3) + 0x58 - lv4.BASE)[0]
        cls.pool_desc_va = (0x63BCACFA + 4 + lit_r6) & 0xFFFFFFFF
        cls.pool_hdr_oom = bytes(h.mu.mem_read(cls.pool_singleton, 0x20))
        cls.pool_desc_oom = bytes(h.mu.mem_read(cls.pool_desc_va, 0x100))

        h.mu.mem_write(POOL_ARENA_VA, b"\x00" * POOL_ARENA_SZ)
        init_ok = cls._call_arm(h, 0x63BCACEC | 1, cls.pool_singleton, POOL_ARENA_VA, POOL_ARENA_SZ)
        assert init_ok == 1 and not h.stub_hits
        cls.pool_hdr_live = bytes(h.mu.mem_read(cls.pool_singleton, 0x20))
        cls.pool_desc_live = bytes(h.mu.mem_read(cls.pool_desc_va, 0x100))
        cls.pool_arena_clean = bytes(h.mu.mem_read(POOL_ARENA_VA, 0x34000))

        # Link 7th binary dmm.ko at 0x00900000 -> ORIL slot +704 (0x635c60d8 + 704 = dmm_direct_call)
        try:
            h.mu.mem_map(DMM_BASE_VA, 0x100000)
        except UcError:
            pass
        h.mu.mem_write(DMM_EXT_BASE, struct.pack("<I", 0xE12FFF1E) * 0x200)
        dmm_path = kmod / "dmm.ko"
        if dmm_path.is_file():
            dmm_ext_d: dict[str, int] = {}
            dmm_ext_r: dict[int, str] = {}
            dmm_fns = _load_ko_reloc(h.mu, dmm_path.read_bytes(), DMM_BASE_VA, DMM_EXT_BASE, dmm_ext_d, dmm_ext_r, cls.uipc_fns)
            regs4 = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)

            def on_dmm_ext(u: Uc, addr: int, _sz: int, _d: object) -> None:
                nm = dmm_ext_r.get(addr & ~3)
                if not nm:
                    return
                args = [u.reg_read(r) for r in regs4]
                rv = 0
                if nm == "__memzero":
                    if 0 < args[1] <= 0x20000:
                        u.mem_write(args[0], bytes(args[1]))
                elif nm == "memset":
                    if 0 < args[2] <= 0x20000:
                        u.mem_write(args[0], bytes([args[1] & 0xFF]) * args[2])
                    rv = args[0]
                elif nm in ("memcpy", "memmove", "__copy_to_user", "__copy_from_user"):
                    if 0 < args[2] <= 0x20000:
                        u.mem_write(args[0], bytes(u.mem_read(args[1], args[2])))
                    rv = 0 if nm.startswith("__copy") else args[0]
                elif nm == "__aeabi_uidiv":
                    rv = args[0] // args[1] if args[1] else 0
                elif nm == "__aeabi_uldivmod":
                    num = args[0] | (args[1] << 32)
                    den = args[2] | (args[3] << 32)
                    q, rem = (num // den, num % den) if den else (0, 0)
                    rv = q & 0xFFFFFFFF
                    u.reg_write(UC_ARM_REG_R1, (q >> 32) & 0xFFFFFFFF)
                    u.reg_write(UC_ARM_REG_R2, rem & 0xFFFFFFFF)
                    u.reg_write(UC_ARM_REG_R3, (rem >> 32) & 0xFFFFFFFF)
                elif nm == "hwtimer_read_clock_cpu":
                    rv = 1000
                    u.reg_write(UC_ARM_REG_R1, 0)
                elif nm in ("__udif_kmalloc", "kmem_cache_alloc", "__kmalloc", "vmalloc", "kzalloc"):
                    sz = 0xC000 if nm == "kmem_cache_alloc" else max(args[1] if nm == "__udif_kmalloc" else args[0], 16)
                    sz = min(sz, 0x20000)
                    ptr = (h.kmalloc_cur[0] + 15) & ~15
                    if ptr + sz >= 0x00680000:
                        ptr = 0x00480000
                    h.kmalloc_cur[0] = ptr + sz
                    u.mem_write(ptr, bytes(sz))
                    rv = ptr
                u.reg_write(UC_ARM_REG_R0, rv)

            h.mu.hook_add(UC_HOOK_CODE, on_dmm_ext, begin=DMM_EXT_BASE, end=DMM_EXT_BASE + 0x7FC)
            cls._call_arm(h, cls.uipc_fns["osal_reg_sync_msg_queue_cb"], 0x00910042, h.priv + 0x73000, cls.avcam_ret0_cb, 1)
            if "dmm_direct_call" in dmm_fns:
                cls.dmm_direct_va = dmm_fns["dmm_direct_call"]
                h.mu.mem_write(0x635C60D8 + 704, struct.pack("<I", cls.dmm_direct_va))
                if "dmm_log_lkm_CreateArea" in dmm_fns:
                    cls._call_arm(h, dmm_fns["dmm_log_lkm_CreateArea"])
                if "dmm_ctrl_SyncMsg" in dmm_fns:
                    sync_va = dmm_fns["dmm_ctrl_SyncMsg"]
                    ctrl_info = struct.unpack("<I", h.mu.mem_read(sync_va - 4, 4))[0]
                    if DMM_BASE_VA <= ctrl_info < DMM_BASE_VA + 0x100000:
                        cmdq = DMM_BASE_VA + 0xE0000
                        h.mu.mem_write(cmdq, bytes(0x200))
                        h.mu.mem_write(ctrl_info + 0x128, struct.pack("<I", cmdq))
                cls.dmm_snap = bytes(h.mu.mem_read(DMM_BASE_VA, 0xF0000))
                cls.has_dmm = True

        h.reset_for_fn()
        cls.harness = h
        index = leaf_specs.Index(db_path)
        cls.book = lv3.WitnessBookV3(h.img, index, db_path, REPO_ROOT)

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._orig_exts is not None:
            lv2.ALLOWED_KERNEL_EXTS_V2 = cls._orig_exts

    @staticmethod
    def _call_arm(h: lv4.LinkedHarnessV4, fn_va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
        h.mu.reg_write(UC_ARM_REG_CPSR, 0x13)
        h.mu.reg_write(UC_ARM_REG_R0, r0 & 0xFFFFFFFF)
        h.mu.reg_write(UC_ARM_REG_R1, r1 & 0xFFFFFFFF)
        h.mu.reg_write(UC_ARM_REG_R2, r2 & 0xFFFFFFFF)
        h.mu.reg_write(UC_ARM_REG_R3, r3 & 0xFFFFFFFF)
        h.mu.reg_write(UC_ARM_REG_SP, h.sp_init)
        h.mu.reg_write(UC_ARM_REG_LR, h.ret_base)
        h.mu.emu_start(fn_va, h.ret_base, count=400_000)
        return h.mu.reg_read(UC_ARM_REG_R0)

    def _apply_env_v11(self, h: lv4.LinkedHarnessV4, u_state: int, pool_live: bool, dmm_live: bool, qids: list[int], rcv_qids: list[int]) -> None:
        self.force_osal_tmout[0] = (u_state == 5)
        eff_u = 2 if u_state in (4, 5) else u_state
        if eff_u == 0:
            h.mu.mem_write(0x00100000, self.mod_s0)
            h.mu.mem_write(0x00200000, self.low_s0)
            h.kmalloc_cur[0] = self.km_s0
        else:
            h.mu.mem_write(0x00100000, self.mod_s1)
            h.mu.mem_write(0x00200000, self.low_s1)
            h.kmalloc_cur[0] = self.km_s1
            if eff_u in (2, 3):
                peer_cb = self.avcam_ret0_cb if eff_u == 2 else self.avcam_ret1_cb
                for idx_q, q in enumerate(qids[:12]):
                    self._call_arm(h, self.uipc_fns["osal_reg_msg_queue_cb"], q, h.priv + 0x70000 + 8 * idx_q, peer_cb, 0)
                    self._call_arm(h, self.uipc_fns["osal_reg_sync_msg_queue_cb"], q, h.priv + 0x71000 + 8 * idx_q, peer_cb, 1 if eff_u == 3 else 0)
                    self._call_arm(h, self.uipc_fns["osal_sig_sem"], q)
                p_slot = h.priv + 0x72000
                for rq in rcv_qids[:6]:
                    if self._call_arm(h, self.uipc_fns["osal_valloc_msg_wait"], 0x0061003C, p_slot, 0x40, 1) == 0:
                        m_va = struct.unpack("<I", h.mu.mem_read(p_slot, 4))[0]
                        payload_val = 0 if eff_u == 2 else 1
                        h.mu.mem_write(m_va, struct.pack("<16I", *([payload_val] * 16)))
                        self._call_arm(h, self.uipc_fns["osal_snd_msg"], rq, m_va)
        if self.has_dmm:
            h.mu.mem_write(DMM_BASE_VA, self.dmm_snap)
            h.mu.mem_write(0x635C60D8 + 704, struct.pack("<I", self.dmm_direct_va))
            if dmm_live and eff_u >= 1:
                self._call_arm(h, self.uipc_fns["osal_reg_sync_msg_queue_cb"], 0x00910042, h.priv + 0x73000, self.avcam_ret0_cb, 1)
        t_val = 1 if u_state == 4 else 0
        h.mu.mem_write(h.threads + 0x18, struct.pack("<I", t_val))
        h.mu.mem_write(h.threads + 0x24, struct.pack("<I", t_val))
        if pool_live:
            h.mu.mem_write(self.pool_singleton, self.pool_hdr_live)
            h.mu.mem_write(self.pool_desc_va, self.pool_desc_live)
            h.mu.mem_write(POOL_ARENA_VA, self.pool_arena_clean)
        else:
            h.mu.mem_write(self.pool_singleton, self.pool_hdr_oom)
            h.mu.mem_write(self.pool_desc_va, self.pool_desc_oom)
        h.stub_hits.clear()
        h.unhandled_ext_hits.clear()

    def test_re_verify_all_42_7bin_wide48_v11_upgrades_in_linked_vm(self) -> None:
        assert self.harness is not None and self.book is not None
        h = self.harness
        mu = h.mu
        p0, p1, p2, p3 = h.p0, h.p1, h.p2, h.p3
        zero_8k = b"\x00" * 0x8000
        vec_words = [h.low_lvl1 + ((i % 16) * 0x40) for i in range(0x8000 // 4)]
        vec_8k = struct.pack(f"<{len(vec_words)}I", *vec_words)
        seq_words = [(i % 17) for i in range(0x8000 // 4)]
        seq_8k = struct.pack(f"<{len(seq_words)}I", *seq_words)
        tmpl_lvl4 = lv3.v2._pack_ptr_page(0x00044000, 0x8000)
        tmpl_lvl5 = lv3.v2._pack_ptr_page(0x00054000, 0x8000)
        u16_ones_8k = struct.pack("<H", 1) * 0x4000
        bytes1_8k = b"\x01" * 0x8000
        ones_8k = struct.pack("<I", 1) * 0x2000
        sc1_words = [h.low_lvl1 if (i % 2 == 0) else 1 for i in range(0x8000 // 4)]
        sc0_words = [1 if (i % 2 == 0) else h.low_lvl1 for i in range(0x8000 // 4)]
        small_cnt1_8k = struct.pack(f"<{len(sc1_words)}I", *sc1_words)
        small_cnt0_8k = struct.pack(f"<{len(sc0_words)}I", *sc0_words)
        zero_bss_ws = b"\x00" * 0x120000

        rows = [json.loads(ln) for ln in UPGRADES_8_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(rows), 42)

        for row in rows:
            va = int(row["va"], 16)
            entry_va = int(row.get("entry_va", row["va"]), 16)
            cfg = _decode_row_cfg(self.book, va, entry_va, row["index_size"])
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
                    mu.mem_write(0x20320000, self.vt_arena_bytes)
                    r0, r1, r2, r3 = w["regs"]
                    mode = w["m"]
                    lf_one = bool(w["lf"])
                    u_st = w.get("u", 2)
                    pool_live = bool(w.get("pl", 1))
                    dmm_live = bool(w.get("dm", 1))
                    vp = w["vp"]
                    poly_vt = w.get("pvt", 0)
                    bss_mode = w.get("bss_mode", -1)
                    self._apply_env_v11(h, u_st, pool_live, dmm_live, w.get("q", []), w.get("rq", []))
                    v_pcs.clear()
                    _setup_mode_v11(
                        mu, h, mode, zero_8k, vec_8k, seq_8k, tmpl_lvl4, tmpl_lvl5,
                        u16_ones_8k, bytes1_8k, ones_8k, small_cnt1_8k, small_cnt0_8k,
                        self.vt_ret0_8k, self.vt_ret1_8k, lf_one, r0, vp, poly_vt,
                    )
                    saved: list[tuple[int, bytes]] = []
                    for idx_b, ba in w["bss_pairs"]:
                        saved.append((ba, bytes(mu.mem_read(ba, 4))))
                        if bss_mode == -3:
                            mu.mem_write(ba, struct.pack("<I", self.avcam_ret0_cb))
                        elif bss_mode == -4:
                            mu.mem_write(ba, struct.pack("<I", self.avcam_ret1_cb))
                        else:
                            ws_addr = 0x20204000 + idx_b * 0x10000
                            if poly_vt:
                                mu.mem_write(ws_addr, struct.pack("<I", poly_vt))
                            mu.mem_write(ba, struct.pack("<I", ws_addr if mode in (1, 2, 3) else p3))
                    for ma, msz, mv in w["mp"]:
                        a4 = ma & ~3
                        orig4 = struct.unpack("<I", mu.mem_read(a4, 4))[0]
                        if not (lv4.BASE <= (orig4 & ~1) < lv4.CODE_END) and not (
                            0x00100000 <= (orig4 & ~1) < 0x001F0000 and not _in_kmod_rw(a4, self.kmod_rw_ranges)
                        ):
                            saved.append((ma, bytes(mu.mem_read(ma, msz))))
                            mu.mem_write(ma, _pack_val(msz, mv))
                    mu.mem_write(h.sp_init, struct.pack("<12I", p2, p3, 0x20, 0, 0, 0, p0, p1, p2, p3, 0, 1))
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

                    self.assertEqual(mu.reg_read(UC_ARM_REG_PC), h.ret_base, f"Did not return on {row['va']}")
                    self.assertEqual(mu.reg_read(UC_ARM_REG_SP), h.sp_init, f"SP mismatch on {row['va']}")
                    self.assertEqual(h.stub_hits, [], f"Stub hits on {row['va']}")
                    self.assertEqual(h.unhandled_ext_hits, [], f"Unhandled ext hits on {row['va']}")
                    for cs_r in lv3.v2.CALLEE_SAVED_REGS:
                        self.assertEqual(mu.reg_read(cs_r), 0x55AA0000 | cs_r)
                    ret_r0 = mu.reg_read(UC_ARM_REG_R0)
                    c_vis.update(v_pcs)
                    c_edg.update(zip(v_pcs, v_pcs[1:]))
                    r_items.append([w["name"], [r0, r1, r2, r3], ret_r0, len(v_pcs)])
            finally:
                mu.hook_del(vhk)

            self.assertEqual(c_vis, local_pcs, f"Incomplete instruction coverage on {row['va']}")
            self.assertTrue(all(e in c_edg for e in req_edges), f"Missing branch edge on {row['va']}")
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
            self.assertEqual(digest, row["receipt_sha256"], f"Receipt mismatch on {row['va']}")


if __name__ == "__main__":
    unittest.main()
