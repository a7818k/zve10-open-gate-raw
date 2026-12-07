"""Verification tests for E5015: Shard 9R Slot-3 VA-band EXIF/MakerNote IFD stream, all-byte-nonzero .bss, and LDR [PC] literal-pool contracts."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import struct
import unittest
from unittest import mock

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_MODE_THUMB, UC_PROT_ALL, Uc, UcError
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP

from tools.research import avcam_dashboard as dashboard
from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v3_specs as lv3
from tools.research import avcam_linked_v4_specs as lv4
from tools.research import avcam_linked_v6_specs as lv6
from tools.research import avcam_linked_v9_specs as lv9
from tools.research import avcam_s9r_tag_v3_specs as tv3

REPO_ROOT = Path(__file__).resolve().parent.parent
MAP_DIR = REPO_ROOT / "docs" / "avcam-map"
SHARD_9R_PATH = MAP_DIR / "shards" / "S9R_residue.json"
FN1_LEDGER = MAP_DIR / "s3-band-functions-1.jsonl"
FN2_LEDGER = MAP_DIR / "s3-band-functions-2.jsonl"
UP2_LEDGER = MAP_DIR / "s3-band-upgrades-2.jsonl"
EVIDENCE_PATH = REPO_ROOT / "docs" / "evidence" / "5015-avcam-9r-s3-band-v15-exif-ifd-and-bss-upgrades.md"
AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"

SLOT3_BAND_MIN = 0x63900000
SLOT3_BAND_MAX = 0x63AA0000

BASE = lv9.BASE
CODE_END = lv9.CODE_END
AVCAM_NEG1_BX = 0x6367439F
VT_ITA_NEG1 = 0x20328100
POOL2_SINGLETON_VA = 0x644089E8
POOL2_ARENA_VA = 0x20880000
POOL2_ARENA_SZ = 0x80000
EXIF_HOLDER = 0x20938000
ZERO_HOLDER = 0x2093A000
EXIF_CTX = 0x20940000
IFD4_VA = 0x20950000
IFD2_VA = 0x20960000
ZERO_CTX = 0x20970000
P_NZ_OBJ = 0x20341104

STATIC_IFD4_TAGS = (
    0x0002, 0x0007, 0x001D, 0x005A, 0x00D2, 0x0201, 0x2008, 0x200C,
    0x2010, 0x201B, 0x201C, 0x201D, 0x201E, 0x202F, 0x9050, 0x9400,
    0x9401, 0x9404, 0x9405, 0x9406, 0x9408, 0x9409, 0x940D, 0x940E,
    0x9412, 0xB001, 0xB026, 0xFFFF,
)
STATIC_IFD2_TAGS = (
    0x7031, 0x7034, 0x7771, 0x7849, 0x784A, 0x784B, 0x784F, 0x7850,
    0x7870, 0x7871, 0x787A, 0x787B, 0x787D, 0x7880, 0x7881, 0x7882,
    0x7883, 0x7884, 0x7885, 0x7886, 0x7887, 0x7888, 0x7889, 0x788D,
    0x788E, 0x788F, 0x7890, 0x78A0, 0x78A1, 0x78B0, 0x78B1, 0x78B2,
    0x78B3, 0x78B4, 0x78B5, 0x78C0, 0x78C1, 0x78C2, 0x794A, 0x794B,
    0x794C, 0x794D, 0x794E, 0x794F, 0x7950, 0x7951, 0x7952, 0x7953,
    0x7954, 0x7955, 0x7956, 0x7957, 0x7958, 0x7959, 0x795A, 0x795B,
    0x795C, 0x795D, 0x795E, 0x797C, 0x797F,
)

# Verbatim 24-byte slice at 0x63a92a70..0x63a92a88 from av-cam.bin (90d515cf...):
VERBATIM_STRUCT_INIT_0X63A92A70_HEX = "80b500af0260002202814260c2601a7480bd00bf9019dd63"

PROVEN_LITERAL_POOL_LDR_PAIRS_94: tuple[tuple[int, int], ...] = (
    (0x63920e34, 0x63920e0a),
    (0x63920e40, 0x63920e26),
    (0x63921668, 0x63921508),
    (0x639251a8, 0x63924d6a),
    (0x63925fa8, 0x639259a6),
    (0x63925fb0, 0x639259ec),
    (0x6392dc38, 0x6392dc14),
    (0x6392de80, 0x6392dc9e),
    (0x6392e560, 0x6392e558),
    (0x63936ca0, 0x63936bfe),
    (0x63945ac0, 0x63945050),
    (0x63945ac4, 0x6394505c),
    (0x63945ac8, 0x6394506c),
    (0x63945acc, 0x6394507c),
    (0x63945ad0, 0x6394508c),
    (0x63945ad4, 0x63945098),
    (0x63945ad8, 0x639450a8),
    (0x63945adc, 0x639450b4),
    (0x63945ae0, 0x639450c4),
    (0x63945ae4, 0x639450d4),
    (0x63945ae8, 0x639450e4),
    (0x63945aec, 0x639450f0),
    (0x63945af0, 0x63945100),
    (0x63945af4, 0x6394510c),
    (0x63945af8, 0x6394511c),
    (0x63945afc, 0x6394512c),
    (0x63966db0, 0x63966c60),
    (0x63979b2c, 0x63979ac0),
    (0x63979b30, 0x63979b00),
    (0x6398b59c, 0x6398b56c),
    (0x639a1850, 0x639a17bc),
    (0x639b2b10, 0x639b2ac2),
    (0x639b2b4c, 0x639b2b28),
    (0x639b2d1c, 0x639b2b68),
    (0x639b42e4, 0x639b3f14),
    (0x639c9494, 0x639c8ea2),
    (0x639c94a0, 0x639c8eee),
    (0x639cb0b8, 0x639cb090),
    (0x639cb0bc, 0x639cb0a0),
    (0x639eae24, 0x639eae10),
    (0x639eaf00, 0x639eae30),
    (0x639fd884, 0x639fd774),
    (0x639fd890, 0x639fd788),
    (0x639fd894, 0x639fd78a),
    (0x639fd898, 0x639fd820),
    (0x639fd8a4, 0x639fd834),
    (0x639fdb9c, 0x639fdb2e),
    (0x639ffc38, 0x639ffaee),
    (0x639ffe20, 0x639ffdde),
    (0x639ffed4, 0x639ffe86),
    (0x63a0466c, 0x63a044e2),
    (0x63a06dcc, 0x63a06c48),
    (0x63a22d38, 0x63a22cf6),
    (0x63a2be84, 0x63a2be66),
    (0x63a318dc, 0x63a31752),
    (0x63a318f0, 0x63a3178a),
    (0x63a31908, 0x63a317f6),
    (0x63a3190c, 0x63a31800),
    (0x63a3191c, 0x63a3183a),
    (0x63a37938, 0x63a37776),
    (0x63a39b2c, 0x63a399c0),
    (0x63a39bfc, 0x63a39b90),
    (0x63a3a82c, 0x63a3a59c),
    (0x63a3ac24, 0x63a3a8a8),
    (0x63a3ac30, 0x63a3a8d2),
    (0x63a3ac3c, 0x63a3a8fc),
    (0x63a3ac48, 0x63a3a926),
    (0x63a3af4c, 0x63a3ad22),
    (0x63a3af94, 0x63a3ae4e),
    (0x63a3be08, 0x63a3b1b2),
    (0x63a3be2c, 0x63a3b1f8),
    (0x63a3bf28, 0x63a3b3f4),
    (0x63a3bf34, 0x63a3b408),
    (0x63a3d5a8, 0x63a3ce54),
    (0x63a4b5a0, 0x63a4b4da),
    (0x63a4b5c8, 0x63a4b554),
    (0x63a4b5cc, 0x63a4b55a),
    (0x63a4b5d0, 0x63a4b560),
    (0x63a4b5d4, 0x63a4b566),
    (0x63a4d428, 0x63a4d2e6),
    (0x63a4d434, 0x63a4d300),
    (0x63a4d438, 0x63a4d308),
    (0x63a4d43c, 0x63a4d312),
    (0x63a4d458, 0x63a4d34c),
    (0x63a4d464, 0x63a4d376),
    (0x63a4d488, 0x63a4d3d8),
    (0x63a4d48c, 0x63a4d3de),
    (0x63a4d490, 0x63a4d3e0),
    (0x63a53a04, 0x63a539c0),
    (0x63a553a4, 0x63a55302),
    (0x63a553a8, 0x63a55308),
    (0x63a76b14, 0x63a76ace),
    (0x63a76b1c, 0x63a76adc),
    (0x63a9a81c, 0x63a9a744),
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
        for sub in ("extracted_a6400", "extracted_Update_ILCE6400V200"):
            cand = r / "firmware" / sub / "firmware.tar_unpacked"
            if (cand / "0700_part_image" / "dev" / "nflasha3_unpacked" / "av-cam.bin").is_file():
                tar_root = cand
                break
        if tar_root is not None:
            break
    for r in roots:
        cand_db = r / "artifacts" / "analysis" / "avcam-map" / "avcam_map.sqlite"
        if cand_db.is_file():
            db_path = cand_db
            break
    if tar_root is None or db_path is None:
        return None
    return tar_root, db_path


class _ReplayHarnessE5015(lv9.LinkedHarnessV9):
    """Cold verification VM for E5015 EXIF/MakerNote IFD & all-byte-nonzero .bss contracts."""

    def __init__(self, tar_root: Path) -> None:
        self.dirty_rw: set[int] = set()
        self.ita_neg1_page = (
            b"\x00" * 0xF4
            + struct.pack("<3I", 0, 0, lv9.TINFO_OBJ)
            + struct.pack("<I", AVCAM_NEG1_BX) * 1984
        )
        ifd4 = bytearray(0x4000)
        for idx, t in enumerate(STATIC_IFD4_TAGS):
            struct.pack_into("<HHII", ifd4, 4 + 12 * idx, t, 7, 0x200, 0x0800)
        self.static_ifd4_bytes = bytes(ifd4)

        ifd2 = bytearray(0x4000)
        struct.pack_into("<H", ifd2, 0, len(STATIC_IFD2_TAGS))
        for idx, t in enumerate(STATIC_IFD2_TAGS):
            struct.pack_into("<HHII", ifd2, 2 + 12 * idx, t, 7, 0x100, 0x0800)
        self.static_ifd2_bytes = bytes(ifd2)

        holder = bytearray(0x2000)
        for off in range(0, 0x2000, 4):
            struct.pack_into("<I", holder, off, EXIF_CTX)
        self.exif_holder_bytes = bytes(holder)

        super().__init__(tar_root)
        mapped = {b for b, _e, _p in self.mu.mem_regions()}
        if 0x70000000 not in mapped:
            self.mu.mem_map(0x70000000, 0x10000000)

        def _on_extra_w(_u, _acc, addr: int, size: int, _val: int, _d: object) -> None:
            lo = addr & ~0xFFF
            hi = ((addr + max(size, 1) - 1) & ~0xFFF) + 0x1000
            for pg in range(lo, hi, 0x1000):
                self.dirty_pages.add(pg)

        self.mu.hook_add(UC_HOOK_MEM_WRITE, _on_extra_w, begin=0x70000000, end=0x7FFFFFFF)
        self.mu.hook_add(UC_HOOK_MEM_WRITE, _on_extra_w, begin=0x20340000, end=0x2035FFFF)
        self.mu.hook_add(UC_HOOK_MEM_WRITE, _on_extra_w, begin=0x20938000, end=0x2097FFFF)

        self.mu.mem_write(self.tasks + 8, struct.pack("<I", 0x0021E000))
        self.zero_struct_blob = b"\x00" * 0x2000

        tp_boot: list[int] = []
        self._run_v8(0x63AA2CEC, None, (0, 0, 0, 0), self.zero_low4, False, False, [], [], tp_boot, step_cap=500_000)
        s_classic = struct.unpack("<I", self.mu.mem_read(0x643A8DA4, 4))[0]
        if CODE_END <= s_classic < 0x649FFFF0:
            self.mu.mem_write(s_classic, struct.pack("<I", 0x100))

        self._run_v8(0x63BCACEC, None, (POOL2_SINGLETON_VA, POOL2_ARENA_VA, POOL2_ARENA_SZ, 0), self.zero_low4, False, False, [], [], tp_boot, step_cap=200_000)
        for pg in range(POOL2_ARENA_VA, POOL2_ARENA_VA + 0x38000, 0x1000):
            data = bytes(self.mu.mem_read(pg, 0x1000))
            if data != self.zero_page:
                self.tracked_boot_pages[pg] = data

        ctx_blob = bytearray(0x8000)
        for off in range(0, 0x8000, 4):
            struct.pack_into("<I", ctx_blob, off, IFD2_VA if off < 0x4800 else IFD4_VA)
        self.exif_ctx_bytes = bytes(ctx_blob)

        pnz_blob = bytearray(0x10000)
        for off in range(0, 0x10000, 4):
            struct.pack_into("<I", pnz_blob, off, self.lvl1)
        struct.pack_into("<I", pnz_blob, P_NZ_OBJ - 0x20340000, lv9.VT_ITA_RET0)
        self.pnz_bytes = bytes(pnz_blob)

        self._install_static_arenas(use_static_ifd=False)
        self.rw_snap = bytes(self.mu.mem_read(CODE_END, len(self.rw_snap)))
        self.mu.mem_write(CODE_END | 0x80000000, self.rw_snap)
        self.dirty_pages.clear()
        self.dirty_exec_pages.clear()

        def _on_rw_w(_u, _acc, addr: int, sz: int, _val: int, _d: object) -> None:
            lo = addr & ~0xFFF
            hi = ((addr + max(sz, 1) - 1) & ~0xFFF) + 0x1000
            for pg in range(lo, hi, 0x1000):
                self.dirty_rw.add(pg)

        self.mu.hook_add(UC_HOOK_MEM_WRITE, _on_rw_w, begin=CODE_END, end=0x649FFFFF)
        self.dirty_rw.clear()

    def _install_static_arenas(self, use_static_ifd: bool) -> None:
        ifd4_b = self.static_ifd4_bytes if use_static_ifd else (b"\x00" * 0x4000)
        ifd2_b = self.static_ifd2_bytes if use_static_ifd else (b"\x00" * 0x4000)
        for bva, blob in (
            (EXIF_HOLDER, self.exif_holder_bytes),
            (ZERO_HOLDER, b"\x00" * 0x2000),
            (EXIF_CTX, self.exif_ctx_bytes),
            (IFD4_VA, ifd4_b),
            (IFD2_VA, ifd2_b),
            (ZERO_CTX, b"\x00" * 0x8000),
            (0x20340000, self.pnz_bytes),
        ):
            self.mu.mem_write(bva, blob)
            for pgo in range(0, len(blob), 0x1000):
                self.tracked_boot_pages[bva + pgo] = blob[pgo : pgo + 0x1000]

    def reset_for_fn_mode(self, use_static_ifd: bool) -> None:
        super().reset_for_fn()
        if hasattr(self, "exif_ctx_bytes"):
            self._install_static_arenas(use_static_ifd=use_static_ifd)
            self.dirty_pages.clear()
            self.dirty_rw.clear()

    def restore_guest_dirty_fast(self) -> None:
        super().restore_guest_dirty_fast()
        for pg in self.dirty_rw:
            off = pg - CODE_END
            if 0 <= off <= len(self.rw_snap) - 0x1000:
                self.mu.mem_write(pg, self.rw_snap[off : off + 0x1000])
        self.dirty_rw.clear()

    def _write_itanium_vtables(self) -> None:
        super()._write_itanium_vtables()
        self.mu.mem_write(VT_ITA_NEG1 - 0x100, self.ita_neg1_page)

    def run_spec_cold(self, entry_va: int, spec: dict, tpcs: list[int], use_static_ifd: bool) -> int | None:
        uipc = bool(spec["uipc"])
        self.set_uipc_mode(uipc)
        self._install_static_arenas(use_static_ifd=use_static_ifd)
        self.dirty_pages.clear()
        self.dirty_rw.clear()
        if uipc and spec.get("q_ids") and spec.get("q_cb"):
            cb = self.avcam_ret1_cb if spec["q_cb"] == "ret1" else self.avcam_ret0_cb
            self._reg_both_queues(spec["q_ids"], cb)
            for q in spec["q_ids"][:4]:
                try:
                    self._call_arm(self.uipc_fns["osal_sig_sem"], q)
                except UcError:
                    pass
        if spec.get("rtos_del_flgs") or spec.get("rtos_del_sems"):
            d_tmp: list[int] = []
            for fid in spec.get("rtos_del_flgs", []):
                self._run_v8(0x635DCF14, None, (fid, 0, 0, 0), self.zero_low4, False, False, [], [], d_tmp, step_cap=12_000)
            for sid in spec.get("rtos_del_sems", []):
                self._run_v8(0x635DCE08, None, (sid, 0, 0, 0), self.zero_low4, False, False, [], [], d_tmp, step_cap=12_000)

        lf_kind = spec["lf"]
        lf = (
            self.one_low4 if lf_kind == "one"
            else self.u16_ones_low4 if lf_kind == "u16"
            else self.bytes1_low4 if lf_kind == "b1"
            else self.zero_low4
        )
        ops_m = int(spec.get("ops", 0))
        extra_bp = [(a, rsz, v) for a, rsz, v in spec["bp"]]
        if ops_m == 3:
            for off in range(0, 0x100, 4):
                extra_bp.append((self.low_lvl1 + off, 4, AVCAM_NEG1_BX))
                extra_bp.append((self.lvl1 + off, 4, AVCAM_NEG1_BX))
            ops_m = 0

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
            ops_mode=ops_m,
            ios_mode=bool(spec.get("ios", False)),
            pool_on=bool(spec.get("pl", False)),
            step_cap=28_000,
        )


class OfflineS9RS3BandV15ExifIfdTests(unittest.TestCase):
    """Offline CI checks for s3-band-functions-1/2.jsonl, s3-band-upgrades-2.jsonl, and 0x63a92a70."""

    def test_ledgers_are_sorted_disjoint_and_shard_synced(self) -> None:
        self.assertTrue(FN1_LEDGER.is_file())
        self.assertTrue(FN2_LEDGER.is_file())
        self.assertTrue(UP2_LEDGER.is_file())
        self.assertTrue(EVIDENCE_PATH.is_file())
        self.assertEqual(len(PROVEN_LITERAL_POOL_LDR_PAIRS_94), 94)

        shards = dashboard.load_shards(MAP_DIR)
        dashboard.validate(shards, dashboard.load_denominators(MAP_DIR))
        fn = shards["9R"]["functions"]
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], fn["total"])
        self.assertTrue(any("E5015" in n for n in shards["9R"]["notes"]))

        fn1_rows = leaf_specs.read_ledger(FN1_LEDGER)
        fn2_rows = leaf_specs.read_ledger(FN2_LEDGER)
        up2_rows = leaf_specs.read_ledger(UP2_LEDGER)
        self.assertEqual(len(fn1_rows), 13)
        self.assertEqual(len(fn2_rows), 5)
        self.assertEqual(len(up2_rows), 87)

        fn2_vas = [int(r["va"], 16) for r in fn2_rows]
        up2_vas = [int(r["va"], 16) for r in up2_rows]
        lit_vas = [va for va, _pc in PROVEN_LITERAL_POOL_LDR_PAIRS_94]
        self.assertEqual(fn2_vas, sorted(set(fn2_vas)))
        self.assertEqual(up2_vas, sorted(set(up2_vas)))
        self.assertEqual(lit_vas, sorted(set(lit_vas)))
        self.assertTrue(all(SLOT3_BAND_MIN <= v < SLOT3_BAND_MAX for v in fn2_vas))
        self.assertTrue(all(SLOT3_BAND_MIN <= v < SLOT3_BAND_MAX for v in up2_vas))
        self.assertTrue(all(SLOT3_BAND_MIN <= v < SLOT3_BAND_MAX for v in lit_vas))

        other_fn_vas: set[int] = set()
        prior_dec_vas: set[int] = set()
        for p in sorted(MAP_DIR.glob("*functions*.jsonl")):
            for rec in leaf_specs.read_ledger(p):
                v = int(rec["va"], 16)
                if p.name != FN2_LEDGER.name:
                    other_fn_vas.add(v)
                st = rec.get("state") or ("DECOMPILED" if "decompiled" in p.name else "SPEC_READY")
                if st == "DECOMPILED":
                    prior_dec_vas.add(v)
        self.assertEqual(set(fn2_vas) & other_fn_vas, set())
        self.assertEqual(set(lit_vas) & (other_fn_vas | set(fn2_vas)), set())
        self.assertTrue(set(up2_vas).issubset(prior_dec_vas))

        other_up_vas: set[int] = set()
        for p in sorted(MAP_DIR.glob("*upgrades*.jsonl")):
            if p.name == UP2_LEDGER.name:
                continue
            for rec in leaf_specs.read_ledger(p):
                other_up_vas.add(int(rec["va"], 16))
        self.assertEqual(set(up2_vas) & other_up_vas, set())

    def test_verbatim_struct_initializer_0x63a92a70_in_unicorn(self) -> None:
        blob = bytes.fromhex(VERBATIM_STRUCT_INIT_0X63A92A70_HEX)
        self.assertEqual(len(blob), 24)
        insns = list(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(blob[:18], 0x63A92A70))
        self.assertEqual([i.mnemonic for i in insns], ["push", "add", "str", "movs", "strh", "str", "str", "strb", "pop"])

        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        for pg in (0x63A92000, 0x71000000):
            mu.mem_map(pg, 0x2000, UC_PROT_ALL)
        mu.mem_write(0x63A92A70, blob)
        mu.mem_write(0x71000100, b"\xff" * 0x40)
        mu.mem_write(0x71000200, b"\xff" * 0x40)
        mu.reg_write(UC_ARM_REG_R0, 0x71000100)
        mu.reg_write(UC_ARM_REG_R2, 0xCAFEBABE)
        mu.reg_write(UC_ARM_REG_R3, 0x71000200)
        mu.reg_write(UC_ARM_REG_SP, 0x71001F00)
        mu.reg_write(UC_ARM_REG_LR, 0x63A92B00 | 1)
        mu.emu_start(0x63A92A70 | 1, 0x63A92B00, count=32)

        w0, w4, h8, wc = struct.unpack("<IIHI", bytes(mu.mem_read(0x71000100, 14))[:8] + bytes(mu.mem_read(0x71000108, 2)) + bytes(mu.mem_read(0x7100010C, 4)))
        self.assertEqual((w0, w4, h8, wc), (0xCAFEBABE, 0, 0, 0))
        self.assertEqual(mu.mem_read(0x71000210, 1)[0], 0)

    def test_live_suite_skips_cleanly_without_firmware(self) -> None:
        with mock.patch.dict(os.environ, {"AVCAM_BIN": "__missing__"}):
            self.assertIsNone(_find_tar_and_db())
            with self.assertRaises(unittest.SkipTest):
                LiveS9RS3BandV15ExifIfdTests.setUpClass()


class LiveS9RS3BandV15ExifIfdTests(unittest.TestCase):
    """Live cold re-verification of all 88 SPEC_READY + 4 DECOMPILED + 94 literal-pool E5015 contracts."""

    harness: _ReplayHarnessE5015 | None = None
    index: leaf_specs.Index | None = None
    book: lv3.WitnessBookV3 | None = None

    @classmethod
    def setUpClass(cls) -> None:
        found = _find_tar_and_db()
        if found is None:
            raise unittest.SkipTest("Local ILCE-6400 firmware or avcam_map.sqlite not present")
        tar_root, db_path = found
        cls.harness = _ReplayHarnessE5015(tar_root)
        cls.index = leaf_specs.Index(db_path)
        cls.book = lv3.WitnessBookV3(cls.harness.img, cls.index, db_path, REPO_ROOT)

    def test_re_verify_all_88_spec_ready_4_decompiled_and_94_literal_pool_contracts(self) -> None:
        assert self.harness is not None and self.index is not None and self.book is not None
        h = self.harness
        self.assertEqual(hashlib.sha256(h.img).hexdigest(), AVCAM_SHA256)

        # 1. Byte-prove all 94 LDR Rt, [PC, #disp] literal-pool words
        for lit_va, ldr_pc in PROVEN_LITERAL_POOL_LDR_PAIRS_94:
            self.assertEqual(lit_va & 3, 0)
            w_lit = struct.unpack_from("<I", h.img, lit_va - BASE)[0]
            self.assertEqual((w_lit >> 8) & 0xFE, 0xB4)
            hw0 = struct.unpack_from("<H", h.img, ldr_pc - BASE)[0]
            if 0x4800 <= hw0 <= 0x4FFF:
                tva = ((ldr_pc + 4) & ~3) + (hw0 & 0xFF) * 4
            else:
                self.assertIn(hw0, (0xF8DF, 0xF85F))
                imm12 = struct.unpack_from("<H", h.img, ldr_pc + 2 - BASE)[0] & 0xFFF
                tva = (((ldr_pc + 4) & ~3) + imm12) if hw0 == 0xF8DF else (((ldr_pc + 4) & ~3) - imm12)
            self.assertEqual(tva, lit_va)

        fn2_rows = leaf_specs.read_ledger(FN2_LEDGER)
        up2_rows = leaf_specs.read_ledger(UP2_LEDGER)
        for rec in [*fn2_rows, *up2_rows]:
            v = int(rec["va"], 16)
            raw = h.img[v - BASE : v - BASE + rec["index_size"]]
            self.assertEqual(hashlib.sha256(raw).hexdigest(), rec["body_sha256"], rec["va"])

        sr_rows = [r for r in fn2_rows if r["state"] == "SPEC_READY"] + list(up2_rows)
        self.assertEqual(len(sr_rows), 88)

        for row in sr_rows:
            va = int(row["va"], 16)
            sz, _reg, orig = self.index.rows[va]
            res = lv6.resolve_and_decode_v6(self.book, va, sz, orig)
            self.assertIsNotNone(res, row["va"])
            assert res is not None and res[2] is not None
            entry_va, _wit, (local_pcs, req_raw, _callees, _cmps, _bs) = res
            dead = tv3.find_unsatisfiable_partition_edges(h.img, self.book.md_strict, local_pcs, req_raw)
            req_set = {e for e in req_raw if e not in dead}
            end_bound = max(va + sz, max(local_pcs) + 4)

            use_static_ifd = "s3_band_v16" in ",".join(row.get("roles", [])) and not any(
                IFD4_VA <= bp_a < ZERO_CTX for sp in row["winning_specs"] for bp_a, _, _ in sp["bp"]
            )
            h.reset_for_fn_mode(use_static_ifd=use_static_ifd)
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
                    rv = h.run_spec_cold(entry_va, sp, v_tpcs, use_static_ifd=use_static_ifd)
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
