"""Unicorn 6-binary DMM-linked closure of all 3/3 S1C tags (100% SPEC_READY),
93 new SPEC_READY S1C functions (10 -> 103), and 76 new DECOMPILED S1C functions (E4008).
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
from typing import Dict, List, Set, Tuple
import unittest

try:
    from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_MODE_ARM, Uc
    from unicorn.arm_const import (
        UC_ARM_REG_C1_C0_2,
        UC_ARM_REG_C13_C0_3,
        UC_ARM_REG_CPSR,
        UC_ARM_REG_FPEXC,
        UC_ARM_REG_LR,
        UC_ARM_REG_PC,
        UC_ARM_REG_R0,
        UC_ARM_REG_R1,
        UC_ARM_REG_R2,
        UC_ARM_REG_R3,
        UC_ARM_REG_SP,
        UC_CPU_ARM_CORTEX_A9,
    )

    HAS_DEPS = True
except ImportError:  # pragma: no cover
    HAS_DEPS = False

from tests import test_avcam_s1b_liro_backup_commands as s1b
from tools.research import avcam_dag_specs, avcam_linked_specs
from tools.research import avcam_linked_v2_specs as lv2
from tools.research import thumb_leaf_contract as leaf

ROOT = Path(__file__).resolve().parents[1]
S1C_SHARD_PATH = ROOT / "docs" / "avcam-map" / "shards" / "S1C_memory_dma.json"

AVCAM_BASE = 0x635C6000
CODE_LOW = 0x635C6000
CODE_HIGH = 0x63DD6000
DMM_KO_SHA256 = "c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f"
UTIMER_KO_SHA256 = "10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436"
DMM_CONFIG_SHA256 = "3e68b4f482ba24fceea1b572c8e2c5ee132f3fdd93ade64e634df47448bd3abd"

PRIOR_S1C_SPEC_READY: Set[int] = {
    0x636845EC,
    0x6377D318,
    0x637ACADC,
    0x63979B36,
    0x63A10AE6,
    0x63A53B08,
    0x63AD3B6E,
    0x63B868D2,
    0x63BBE93E,
    0x63BC0D8C,
}
PRIOR_S1C_LOCATED: Set[int] = {
    0x63A5A124,
    0x63A5A218,
    0x63A5A2AC,
    0x63A5A38C,
    0x63A5A46C,
    0x63A5A846,
}
PRIOR_S1C_DECOMPILED: Set[int] = {
    0x635DC810,
    0x63BDC9A8,
    0x63BDCD84,
    0x63BDD540,
    0x63BDE3DC,
    0x63BDEB9C,
    0x63BDEC24,
}

LV2_SR_ROWS: Tuple[Tuple[int, int, int, str], ...] = (
    (0x635F1760, 0x635F1760, 76, "bl"),
    (0x635F61E0, 0x635F61E0, 48, "bl"),
    (0x635FA988, 0x635FA988, 76, "bl"),
    (0x635FD4DA, 0x635FD4D4, 26, "pre-prologue-bl"),
    (0x636086E8, 0x636086E8, 82, "bl"),
    (0x6360FA84, 0x6360FA84, 76, "bl"),
    (0x6362A2C8, 0x6362A2C8, 76, "bl"),
    (0x6363BB1C, 0x6363BB1C, 32, "bl"),
    (0x63663B24, 0x63663B24, 142, "bl"),
    (0x63663E80, 0x63663E80, 100, "bl"),
    (0x63677B68, 0x63677B68, 140, "bl"),
    (0x63677BF4, 0x63677BF4, 140, "bl"),
    (0x63677D0E, 0x63677D0C, 130, "pre-prologue-bl"),
    (0x63679758, 0x63679758, 140, "bl"),
    (0x636797E4, 0x636797E4, 140, "bl"),
    (0x636798FE, 0x636798FC, 130, "pre-prologue-bl"),
    (0x6367EAF4, 0x6367EAF4, 140, "bl"),
    (0x6367EB80, 0x6367EB80, 140, "bl"),
    (0x6367EC9A, 0x6367EC98, 130, "pre-prologue-bl"),
    (0x63687298, 0x63687298, 140, "bl"),
    (0x63687324, 0x63687324, 140, "bl"),
    (0x6368743E, 0x6368743C, 126, "pre-prologue-bl"),
    (0x63687A98, 0x63687A98, 140, "bl"),
    (0x63687B24, 0x63687B24, 140, "bl"),
    (0x63687C3E, 0x63687C3C, 126, "pre-prologue-bl"),
    (0x63688964, 0x63688964, 140, "bl"),
    (0x636889F0, 0x636889F0, 140, "bl"),
    (0x63688B0A, 0x63688B08, 130, "pre-prologue-bl"),
    (0x636905F0, 0x636905F0, 140, "bl"),
    (0x6369067C, 0x6369067C, 140, "bl"),
    (0x63690796, 0x63690794, 130, "pre-prologue-bl"),
    (0x636CD99E, 0x636CD998, 26, "pre-prologue-bl"),
    (0x636F4F4A, 0x636F4F44, 50, "pre-prologue-bl"),
    (0x6371E388, 0x6371E388, 32, "bl"),
    (0x6372D70E, 0x6372D708, 28, "pre-prologue-bl"),
    (0x63794208, 0x63794208, 76, "data-pointer"),
    (0x637A6044, 0x637A6044, 144, "bl"),
    (0x637BECD4, 0x637BECD4, 1130, "bl"),
    (0x6380D474, 0x6380D474, 80, "bl"),
    (0x6380D808, 0x6380D808, 118, "bl"),
    (0x6380D8A8, 0x6380D8A8, 48, "bl"),
    (0x6380E6C8, 0x6380E6C8, 76, "bl"),
    (0x63833828, 0x63833828, 124, "bl"),
    (0x6384D3FC, 0x6384D3FC, 88, "switch-or-vfp-caller-bl"),
    (0x6387C646, 0x6387C644, 490, "pre-prologue-bl"),
    (0x63884F60, 0x63884F58, 592, "pre-prologue-bl"),
    (0x638DD928, 0x638DD928, 128, "bl"),
    (0x638E4A84, 0x638E4A84, 122, "bl"),
    (0x639022C8, 0x639022C0, 48, "data-pointer"),
    (0x6390233C, 0x6390233C, 114, "bl"),
    (0x6392279E, 0x63922798, 74, "pre-prologue-bl"),
    (0x63923846, 0x63923840, 46, "pre-prologue-bl"),
    (0x6397D3C0, 0x6397D3C0, 128, "switch-or-vfp-caller-bl"),
    (0x639C3548, 0x639C3548, 218, "bl"),
    (0x639EE04C, 0x639EE04C, 82, "bl"),
    (0x63A00FA0, 0x63A00FA0, 84, "bl"),
    (0x63A1B750, 0x63A1B750, 76, "bl"),
    (0x63A1D764, 0x63A1D764, 56, "bl"),
    (0x63A1D79C, 0x63A1D79C, 88, "bl"),
    (0x63A220D4, 0x63A220D4, 348, "bl"),
    (0x63A227A0, 0x63A227A0, 428, "bl"),
    (0x63A5A124, 0x63A5A124, 116, "pointer-table"),
    (0x63A65D24, 0x63A65D24, 144, "bl"),
    (0x63A824AC, 0x63A824AC, 32, "bl"),
    (0x63A8D2A6, 0x63A8D2A0, 84, "pointer-table"),
    (0x63ACD666, 0x63ACD664, 100, "pre-prologue-bl"),
    (0x63ACD95E, 0x63ACD958, 250, "pre-prologue-bl"),
    (0x63B265C0, 0x63B265C0, 146, "bl"),
    (0x63B287C4, 0x63B287C4, 36, "bl"),
    (0x63B28E4E, 0x63B28E44, 70, "pre-prologue-bl"),
    (0x63B38E54, 0x63B38E54, 56, "bl"),
    (0x63B3AE04, 0x63B3AE04, 102, "bl"),
    (0x63B4D2D8, 0x63B4D2D8, 50, "bl"),
    (0x63B6D526, 0x63B6D51C, 486, "pointer-table"),
    (0x63B7A3F8, 0x63B7A3F4, 54, "pre-prologue-bl"),
    (0x63BDC9A8, 0x63BDC9A8, 88, "pointer-table"),
    (0x63BDCD84, 0x63BDCD84, 64, "pointer-table"),
    (0x63BDD540, 0x63BDD540, 64, "pointer-table"),
    (0x63BDE3DC, 0x63BDE3DC, 108, "pointer-table"),
    (0x63BDEB9C, 0x63BDEB9C, 76, "pointer-table"),
    (0x63BDEC24, 0x63BDEC24, 100, "pointer-table"),
    (0x63BE1334, 0x63BE1334, 144, "pointer-table"),
    (0x63BF4BDE, 0x63BF4BD8, 2594, "data-pointer"),
    (0x63BFA160, 0x63BFA160, 100, "bl"),
)

DAG_SR_ROWS: Tuple[Tuple[int, int, int, str], ...] = (
    (0x636CD7E8, 0x636CD7E8, 36, "bl"),
    (0x637BC518, 0x637BC510, 774, "pre-prologue-bl"),
    (0x638D2A8E, 0x638D2A88, 58, "pre-prologue-bl"),
    (0x638DC944, 0x638DC944, 76, "bl"),
    (0x63963E12, 0x63963E0C, 320, "data-pointer"),
    (0x63965042, 0x6396503C, 2172, "data-pointer"),
    (0x63965EF2, 0x63965EEC, 348, "data-pointer"),
    (0x63DB493C, 0x63DB493C, 332, "pointer-table"),
)

LV2_DEC_ROWS: Tuple[Tuple[int, int, int, str], ...] = (
    (0x635CE7EC, 0x635CE7D8, 404, "pre-prologue-bl"),
    (0x635E1B50, 0x635E1B50, 648, "pointer-table"),
    (0x635FD8D8, 0x635FD8D8, 208, "bl"),
    (0x635FE6F4, 0x635FE6F4, 344, "bl"),
    (0x6362F190, 0x6362F190, 156, "bl"),
    (0x6363D22C, 0x6363D228, 1176, "pre-prologue-bl"),
    (0x6367B864, 0x6367B864, 140, "bl"),
    (0x6367B8F0, 0x6367B8F0, 140, "bl"),
    (0x63683268, 0x63683268, 140, "bl"),
    (0x636832F4, 0x636832F4, 140, "bl"),
    (0x636AC7C4, 0x636AC7C4, 356, "bl"),
    (0x637113D4, 0x637113D4, 170, "bl"),
    (0x6371D894, 0x6371D894, 394, "bl"),
    (0x63791916, 0x63791910, 104, "pointer-table"),
    (0x6379D318, 0x6379D318, 320, "bl"),
    (0x637AB424, 0x637AB424, 880, "bl"),
    (0x637B1A46, 0x637B1A40, 534, "pre-prologue-bl"),
    (0x637C8160, 0x637C8160, 340, "bl"),
    (0x637CF344, 0x637CF344, 124, "bl"),
    (0x637E2060, 0x637E2060, 900, "bl"),
    (0x637F0894, 0x637F0894, 1004, "bl"),
    (0x6380FDFC, 0x6380FDFC, 392, "bl"),
    (0x63821254, 0x63821254, 416, "bl"),
    (0x6382646E, 0x6382646C, 854, "pre-prologue-bl"),
    (0x6383B820, 0x6383B820, 160, "bl"),
    (0x63842EC4, 0x63842EC4, 1164, "switch-or-vfp-caller-bl"),
    (0x6385DFB4, 0x6385DFB4, 160, "bl"),
    (0x63873AB8, 0x63873AB8, 680, "pointer-table"),
    (0x63888B18, 0x63888B18, 360, "bl"),
    (0x638A70BC, 0x638A70BC, 216, "bl"),
    (0x638C68A4, 0x638C68A4, 66, "bl"),
    (0x638C75E0, 0x638C75E0, 884, "bl"),
    (0x638C7B44, 0x638C7B44, 900, "bl"),
    (0x638CA0A4, 0x638CA0A4, 388, "bl"),
    (0x638D67CC, 0x638D67CC, 1008, "bl"),
    (0x638E4354, 0x638E4354, 228, "bl"),
    (0x638FA804, 0x638FA800, 72, "switch-or-vfp-caller-bl"),
    (0x639049FC, 0x639049FC, 508, "pointer-table"),
    (0x6391E48E, 0x6391E48C, 392, "pre-prologue-bl"),
    (0x6392C2D6, 0x6392C2D0, 222, "pre-prologue-bl"),
    (0x6392CEFC, 0x6392CEFC, 160, "bl"),
    (0x6397137C, 0x6397137C, 564, "bl"),
    (0x6397CFDC, 0x6397CFDC, 616, "bl"),
    (0x6397EB20, 0x6397EB20, 496, "bl"),
    (0x639BDDB4, 0x639BDDB4, 164, "bl"),
    (0x639D3E04, 0x639D3E04, 3552, "bl"),
    (0x63A09970, 0x63A09970, 268, "bl"),
    (0x63A22B10, 0x63A22B10, 440, "bl"),
    (0x63A481D2, 0x63A481D0, 146, "pre-prologue-bl"),
    (0x63A53BFC, 0x63A53BFC, 412, "bl"),
    (0x63A5A846, 0x63A5A844, 404, "pre-prologue-bl"),
    (0x63A954F0, 0x63A954F0, 118, "bl"),
    (0x63AC9626, 0x63AC9624, 414, "pre-prologue-bl"),
    (0x63ACA734, 0x63ACA734, 356, "pointer-table"),
    (0x63ACB1EC, 0x63ACB1EC, 540, "bl"),
    (0x63ACB408, 0x63ACB408, 892, "bl"),
    (0x63ACD76A, 0x63ACD768, 80, "pre-prologue-bl"),
    (0x63AD5518, 0x63AD5518, 328, "bl"),
    (0x63B2B362, 0x63B2B360, 124, "pre-prologue-bl"),
    (0x63B2B71A, 0x63B2B714, 370, "pre-prologue-bl"),
    (0x63B303B8, 0x63B303B8, 156, "bl"),
    (0x63B342C0, 0x63B342C0, 68, "bl"),
    (0x63B3CCE8, 0x63B3CCE8, 180, "bl"),
    (0x63B4D870, 0x63B4D870, 436, "bl"),
    (0x63B5D544, 0x63B5D544, 708, "bl"),
    (0x63B7AAD0, 0x63B7AAD0, 244, "bl"),
    (0x63B8C0B4, 0x63B8C0B4, 816, "bl"),
    (0x63B8EC74, 0x63B8EC74, 264, "bl"),
    (0x63BAB88A, 0x63BAB888, 1044, "pre-prologue-bl"),
    (0x63BBE3AC, 0x63BBE3AC, 236, "bl"),
    (0x63BC0EC4, 0x63BC0EC4, 220, "bl"),
    (0x63BC1AE8, 0x63BC1AE8, 376, "bl"),
    (0x63BC27F0, 0x63BC27F0, 260, "bl"),
    (0x63BFD4F0, 0x63BFD4E4, 730, "switch-or-vfp-caller-bl"),
    (0x63DB3AB4, 0x63DB3AB4, 1128, "pointer-table"),
)

POINTER_TABLE_SLOTS: Dict[int, str] = {
    0x635E1B50: "0x644e366c",
    0x63791916: "0x6452e194",
    0x63873AB8: "0x6453d0c0",
    0x639049FC: "0x645a9ecc",
    0x63A5A124: "0x64559518",
    0x63A8D2A6: "0x64500e84",
    0x63ACA734: "0x64560a24",
    0x63B6D526: "0x645643d4",
    0x63BDC9A8: "0x64577d9c",
    0x63BDCD84: "0x64577c0c",
    0x63BDD540: "0x64577a2c",
    0x63BDE3DC: "0x6457763c",
    0x63BDEB9C: "0x6457753c",
    0x63BDEC24: "0x6457751c",
    0x63BE1334: "0x64577ddc",
    0x63DB3AB4: "0x64562c9c",
    0x63DB493C: "0x64562d4c",
}


class SyntheticS1cShardAndDmmProtocolTests(unittest.TestCase):
    """Offline CI checks for S1C 100% MMIO/tag closure and disjoint function accounting."""

    def test_s1c_shard_counters_and_100_percent_tags_and_mmio(self) -> None:
        shard = json.loads(S1C_SHARD_PATH.read_text(encoding="utf-8"))
        self.assertEqual(shard["domain"], "1C")
        self.assertTrue(all(t["state"] == "SPEC_READY" for t in shard["items"]["tags"]))
        self.assertTrue(all(m["state"] == "SPEC_READY" for m in shard["items"]["mmio"]))
        self.assertEqual(len(shard["items"]["tags"]), 3)
        self.assertEqual(len(shard["items"]["mmio"]), 4)
        fn = shard["functions"]
        self.assertEqual(fn["total"], 336)
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], 336)
        self.assertEqual((fn["unmapped"], fn["located"], fn["decompiled"], fn["spec_ready"]), (0, 0, 176, 160))

    def test_s1c_promoted_function_sets_are_strictly_disjoint(self) -> None:
        sr_vas = {r[0] for r in LV2_SR_ROWS} | {r[0] for r in DAG_SR_ROWS} | {0x638DD51C}
        dec_vas = {r[0] for r in LV2_DEC_ROWS} | {0x63940AD0}
        self.assertEqual(len(sr_vas), 93)
        self.assertEqual(len(dec_vas), 76)
        self.assertEqual(sr_vas & PRIOR_S1C_SPEC_READY, set())
        self.assertEqual(dec_vas & PRIOR_S1C_SPEC_READY, set())
        self.assertEqual(sr_vas & dec_vas, set())

        final_sr = PRIOR_S1C_SPEC_READY | sr_vas
        final_dec = (PRIOR_S1C_DECOMPILED - final_sr) | dec_vas
        final_loc = PRIOR_S1C_LOCATED - final_sr - final_dec
        self.assertEqual((len(final_loc), len(final_dec), len(final_sr)), (4, 77, 103))


@unittest.skipUnless(HAS_DEPS, "Unicorn/Capstone not installed")
class OriginalFirmwareS1cDmmLinkedClosureTests(unittest.TestCase):
    """Execute unmodified Sony 6-binary DMM runtime across all 3 S1C tags and 169 S1C functions."""

    tar_root: Path

    @classmethod
    def setUpClass(cls) -> None:
        s1b.OriginalFirmwareS1bLiroBackupCommandReplayTests.setUpClass()
        tar_root = s1b._find_extracted_tar_root()
        if tar_root is None:
            raise unittest.SkipTest("Extracted Sony ILCE-6400 v2.00 firmware tar not present locally")
        cls.tar_root = tar_root

    def _build_6binary_dmm_vm(self):
        base_cls = s1b.OriginalFirmwareS1bLiroBackupCommandReplayTests
        dmm_raw = (self.tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko").read_bytes()
        utimer_raw = (self.tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko").read_bytes()
        dmm_cfg = (self.tar_root / "0800_appli/setting/DmmConfig.bin").read_bytes()

        self.assertEqual(hashlib.sha256(dmm_raw).hexdigest(), DMM_KO_SHA256)
        self.assertEqual(hashlib.sha256(utimer_raw).hexdigest(), UTIMER_KO_SHA256)
        self.assertEqual(hashlib.sha256(dmm_cfg).hexdigest(), DMM_CONFIG_SHA256)

        ext_base, ret_base = 0x00900000, 0x009FF000
        threads, tasks, tcb_va = 0x00200000, 0x00220000, 0x00230000
        preset_va, scratch, svc_stub = 0x00680000, 0x00880000, 0x00890000
        kmalloc_cur = [0x01000000]
        filp_va = 0x00240000

        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        mu.reg_write(UC_ARM_REG_C1_C0_2, 0x00F00000)
        mu.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
        mu.mem_map(0x00100000, 0x03000000)
        mu.mem_map(0x20000000, 0x04000000)
        mu.mem_map(AVCAM_BASE, 0x64A00000 - AVCAM_BASE)
        mu.mem_map(0xF0000000, 0x0FFF0000)
        mu.mem_write(AVCAM_BASE, base_cls.img)
        mu.mem_write(0x644D3380, base_cls.img[0x645ACF00 - AVCAM_BASE : 0x645ACF00 - AVCAM_BASE + 0xCEE64])
        mu.mem_write(preset_va, base_cls.preset_raw)
        mu.mem_write(ext_base, struct.pack("<I", 0xE12FFF1E) * (0x20000 // 4))
        mu.mem_write(ret_base, struct.pack("<I", 0xE12FFF1E) * 4)
        mu.mem_write(tcb_va + 0x18, struct.pack("<I", 1))
        mu.mem_write(tcb_va + 0x3C, struct.pack("<II", tcb_va + 0x3C, tcb_va + 0x3C))
        mu.reg_write(UC_ARM_REG_C13_C0_3, tcb_va)

        ext_dict: Dict[str, int] = {}
        ext_rev: Dict[int, str] = {}
        uipc_fns, _, _ = base_cls._load_ko(mu, base_cls.uipc_raw, 0x00100000, ext_base + 0x0000, ext_dict, ext_rev)
        for nm, va in uipc_fns.items():
            ext_dict[nm] = va
        utimer_fns, _, _ = base_cls._load_ko(mu, utimer_raw, 0x01E00000, ext_base + 0x2000, ext_dict, ext_rev)
        for nm, va in utimer_fns.items():
            ext_dict.setdefault(nm, va)
        bk_fns, _, _ = base_cls._load_ko(mu, base_cls.backup_raw, 0x00160000, ext_base + 0x4000, ext_dict, ext_rev)
        for nm, va in bk_fns.items():
            ext_dict.setdefault(nm, va)
        dmm_fns, _, _ = base_cls._load_ko(mu, dmm_raw, 0x01800000, ext_base + 0x8000, ext_dict, ext_rev)
        for nm, va in dmm_fns.items():
            ext_dict.setdefault(nm, va)
        liro_fns, liro_secs, liro_elf = base_cls._load_ko(
            mu, base_cls.liro_raw, 0x00120000, ext_base + 0xC000, ext_dict, ext_rev
        )

        lsym = liro_elf.get_section_by_name(".symtab")
        all_fns = {**uipc_fns, **utimer_fns, **bk_fns, **dmm_fns, **liro_fns}
        for idx in range(209):
            slot = 4 * idx
            mu.mem_write(svc_stub + slot, b"\x00\x20\x70\x47")
            mu.mem_write(0x635C60D8 + slot, struct.pack("<I", (svc_stub + slot) | 1))
        for rel in liro_elf.get_section_by_name(".rel.init.data").iter_relocations():
            slot = rel["r_offset"]
            if slot >= 209 * 4:
                continue
            sym = lsym.get_symbol(rel["r_info_sym"])
            shn = sym["st_shndx"]
            if isinstance(shn, int) and shn in liro_secs:
                mu.mem_write(0x635C60D8 + slot, struct.pack("<I", liro_secs[shn] + sym["st_value"]))
            elif sym.name in all_fns:
                mu.mem_write(0x635C60D8 + slot, struct.pack("<I", all_fns[sym.name]))
            elif sym.name in ext_dict:
                mu.mem_write(0x635C60D8 + slot, struct.pack("<I", ext_dict[sym.name]))

        mu.mem_write(threads + 0x08, struct.pack("<I", 0x5F000000))
        mu.mem_write(threads + 0x0C, struct.pack("<I", tasks))
        mu.mem_write(tasks + 8, struct.pack("<I", threads))
        mu.mem_write(tasks + 0x104, struct.pack("<I", 0x101))
        regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)

        def on_ext(u: Uc, addr: int, _sz: int, _d: object) -> None:
            nm = ext_rev.get(addr & ~3)
            if not nm:
                return
            args = [u.reg_read(r) for r in regs]
            rv = 0
            if nm == "__memzero":
                if args[0]:
                    u.mem_write(args[0], bytes(args[1]))
            elif nm == "memset":
                if args[0]:
                    u.mem_write(args[0], bytes([args[1] & 0xFF]) * args[2])
                rv = args[0]
            elif nm in ("memcpy", "memmove", "__copy_to_user", "__copy_from_user"):
                if args[2] > 0:
                    u.mem_write(args[0], bytes(u.mem_read(args[1], args[2])))
                rv = 0 if nm in ("__copy_to_user", "__copy_from_user") else args[0]
            elif nm == "__aeabi_uidiv":
                rv = args[0] // args[1] if args[1] else 0
            elif nm == "__aeabi_uidivmod":
                q = args[0] // args[1] if args[1] else 0
                rem = args[0] % args[1] if args[1] else 0
                u.reg_write(UC_ARM_REG_R1, rem)
                rv = q
            elif nm in ("__kmalloc", "vmalloc", "kzalloc"):
                sz = max(min(args[0], 0x200000), 16)
                ptr = (kmalloc_cur[0] + 15) & ~15
                kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm == "kmem_cache_alloc":
                sz = 0x26000
                ptr = (kmalloc_cur[0] + 15) & ~15
                kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm == "__udif_kmalloc":
                sz = max(min(args[1], 0x200000), 16)
                ptr = (kmalloc_cur[0] + 15) & ~15
                kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm == "filp_open":
                rv = filp_va
            elif nm == "vfs_read":
                pos = struct.unpack("<Q", u.mem_read(args[3], 8))[0]
                chunk = dmm_cfg[pos : pos + args[2]]
                if chunk:
                    u.mem_write(args[1], chunk)
                    u.mem_write(args[3], struct.pack("<Q", pos + len(chunk)))
                rv = len(chunk)
            elif nm == "filp_close":
                rv = 0
            elif nm in ("arch_phys_to_cache", "arch_phys_to_noncache"):
                rv = 0x20000000 + (args[0] & 0x03FFFFFF)
            elif nm == "__get_free_pages":
                sz = 4096 << min(args[1], 8)
                ptr = (kmalloc_cur[0] + 4095) & ~4095
                kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm == "_find_first_zero_bit_le":
                if 0x100000 <= args[0] < 0x3100000 or 0x635C6000 <= args[0] < 0x64A00000:
                    word = struct.unpack("<I", u.mem_read(args[0], 4))[0]
                    rv = next((idx for idx in range(args[1]) if not ((word >> idx) & 1)), args[1])
            elif nm in ("wake_up_process", "pm_is_mem_alive", "osal_create_thread", "osal_create_waitable_thread"):
                rv = 1
            u.reg_write(UC_ARM_REG_R0, rv)

        stub_hits: List[int] = []
        logs: List[Tuple[int, int, int, int]] = []
        mu.hook_add(UC_HOOK_CODE, on_ext, begin=ext_base, end=ext_base + 0x1FFFF)
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: stub_hits.append(a - svc_stub) if (a - svc_stub) % 4 == 0 else None,
            begin=svc_stub,
            end=svc_stub + 0x400,
        )
        mu.hook_add(
            UC_HOOK_CODE,
            lambda u, _a, _s, _d: logs.append(
                (
                    u.reg_read(UC_ARM_REG_R0),
                    u.reg_read(UC_ARM_REG_R1),
                    u.reg_read(UC_ARM_REG_R2),
                    u.reg_read(UC_ARM_REG_R3),
                )
            ),
            begin=0x6393FF0C,
            end=0x6393FF0C,
        )
        mu.hook_add(
            UC_HOOK_MEM_READ,
            lambda u, _t, addr, _sz, _v, _d: u.mem_write(addr, b"\x00\x00\x00\x00") if (addr & 0xFF) == 0x30 else None,
            begin=0xF2A00000,
            end=0xF2BFFFFF,
        )

        def call_fn(
            fn_va: int,
            r0: int = 0,
            r1: int = 0,
            r2: int = 0,
            r3: int = 0,
            stack_arg: int | None = None,
            max_insns: int = 8_000_000,
        ) -> int:
            it_mask = (3 << 25) | (0x3F << 10)
            cpsr = mu.reg_read(UC_ARM_REG_CPSR)
            if cpsr & it_mask:
                mu.reg_write(UC_ARM_REG_CPSR, cpsr & ~it_mask)
            sp = threads + 0x1F00
            if stack_arg is not None:
                mu.mem_write(sp, struct.pack("<I", stack_arg))
            mu.reg_write(UC_ARM_REG_R0, r0)
            mu.reg_write(UC_ARM_REG_R1, r1)
            mu.reg_write(UC_ARM_REG_R2, r2)
            mu.reg_write(UC_ARM_REG_R3, r3)
            mu.reg_write(UC_ARM_REG_SP, sp)
            mu.reg_write(UC_ARM_REG_LR, (ret_base | 1) if (fn_va & 1) else ret_base)
            mu.emu_start(fn_va, ret_base, count=max_insns)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), ret_base)
            return mu.reg_read(UC_ARM_REG_R0)

        self.assertEqual(call_fn(uipc_fns["k_uipc_init"]), 0)
        self.assertEqual(call_fn(uipc_fns["k_osal_init"]), 0)
        self.assertEqual(call_fn(bk_fns["Data_init"], preset_va), 0)
        sp0 = threads + 0x1F00
        mu.mem_write(sp0 - 16, struct.pack("<4I", 0, 0, 0, ret_base | 1))
        mu.reg_write(UC_ARM_REG_SP, sp0 - 16)
        mu.emu_start(0x635DCB22 | 1, ret_base, count=3_000_000)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)

        self.assertEqual(call_fn(utimer_fns["utimer_drv_init"]), 0)
        r7 = struct.unpack("<I", mu.mem_read(0x1800218, 4))[0]
        mu.mem_write(scratch + 0x500, b"/setting/DmmConfig.bin\x00")
        mu.mem_write(r7 + 0x10, struct.pack("<I", scratch + 0x500))
        self.assertEqual(call_fn(dmm_fns["dmm_log_lkm_CreateArea"]), 0)
        self.assertEqual(call_fn(dmm_fns["dmm_module_InitModule"]), 0)

        for idx in range(632):
            if idx in (457, 537):
                continue
            call_fn(struct.unpack_from("<I", base_cls.img, 0x63DCA700 - AVCAM_BASE + 4 * idx)[0])
        call_fn(0x63BE06D4 | 1)
        call_fn(0x6388EB70 | 1, scratch + 0x12C)
        call_fn(0x639220A0 | 1, scratch, 0, 0)
        call_fn(0x638B24A4 | 1)
        self.assertEqual(call_fn(0x6375576C | 1), 0)
        stub_hits.clear()
        logs.clear()
        return mu, call_fn, liro_fns, stub_hits, logs, scratch

    def test_all_three_s1c_memarea_msdebug_tags_and_dmm_close_in_6binary_vm(self) -> None:
        base_cls = s1b.OriginalFirmwareS1bLiroBackupCommandReplayTests
        mu, call_fn, liro_fns, stub_hits, logs, scratch = self._build_6binary_dmm_vm()

        def push_uipc_ack() -> None:
            call_fn(0x635DD500 | 1, 0x2A, 0xB5, scratch + 0x600)
            rq = struct.unpack("<I", mu.mem_read(scratch + 0x600, 4))[0]
            call_fn(0x635DD500 | 1, 0x4A, 0, rq)
            self.assertEqual(call_fn(0x635DD4AC | 1, rq, scratch + 0x604, 16, 1), 0)
            mp = struct.unpack("<I", mu.mem_read(scratch + 0x604, 4))[0]
            self.assertEqual(call_fn(0x635DD3E8 | 1, rq, mp), 0)

        info_a = scratch + 0x1000
        self.assertEqual(call_fn(0x63940284 | 1, 0x292, 0x11, 0, info_a, stack_arg=0xA), 0)
        hdl2 = struct.unpack("<H", mu.mem_read(info_a + 4, 2))[0]
        self.assertEqual(call_fn(0x63940284 | 1, 0x1DF, 0x11, 0, info_a, stack_arg=0xA), 0)
        hdl = struct.unpack("<H", mu.mem_read(info_a + 4, 2))[0]
        self.assertEqual((hdl2, hdl), (0x0403, 0x0404))

        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = True
        mini_pcs, mini_edges, _, _ = avcam_linked_specs.decode_local_cfg(
            base_cls.img, md, 0x638DD778, 0x638DD778 + 248, max_insns=500
        )
        yc_pcs, yc_edges, _, _ = avcam_linked_specs.decode_local_cfg(
            base_cls.img, md, 0x638DD51C, 0x638DD51C + 140, max_insns=500
        )
        raw_pcs, _, _, _ = avcam_linked_specs.decode_local_cfg(
            base_cls.img, md, 0x638DD294, 0x638DD294 + 648, max_insns=500
        )

        seen_mini: Set[int] = set()
        edge_mini: Set[Tuple[int, int]] = set()
        trace_m: List[int] = []
        seen_yc: Set[int] = set()
        edge_yc: Set[Tuple[int, int]] = set()
        trace_y: List[int] = []
        seen_raw: Set[int] = set()
        trace_r: List[int] = []

        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: trace_m.append(a) if a in mini_pcs else None,
            begin=0x638DD778,
            end=0x638DD778 + 248,
        )
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: trace_y.append(a) if a in yc_pcs else None,
            begin=0x638DD51C,
            end=0x638DD51C + 140,
        )
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: trace_r.append(a) if a in raw_pcs else None,
            begin=0x638DD294,
            end=0x638DD294 + 648,
        )

        r2_struct = scratch + 0x3000
        mu.mem_write(r2_struct + 0x62F6, struct.pack("<HH", 320, 240))
        mu.mem_write(r2_struct + 0x62FE, struct.pack("<HH", 640, 480))
        mu.mem_write(r2_struct + 0x7145, b"\x02")
        yc_rec = scratch + 0x12000
        mu.mem_write(yc_rec, struct.pack("<6H", 1920, 1080, 1920, 1080, 0, 0))
        raw_rec = scratch + 0x13000

        # 1. MemAreaMSDebug_MiniRAW (0x638dd778): 54/54 insns, 5/5 branches
        mu.mem_write(0x64430587, b"\x00")
        trace_m.clear()
        self.assertEqual(call_fn(0x638DD778 | 1, 0x81, hdl, r2_struct), 0)
        seen_mini.update(trace_m)
        edge_mini.update(zip(trace_m, trace_m[1:]))

        mu.mem_write(0x64430587, b"\x09")
        mu.mem_write(0x64491361 + 0xF1, b"\x81")
        trace_m.clear()
        self.assertEqual(call_fn(0x638DD778 | 1, 0x55, hdl, r2_struct), 0)
        seen_mini.update(trace_m)
        edge_mini.update(zip(trace_m, trace_m[1:]))

        trace_m.clear()
        self.assertEqual(call_fn(0x638DD778 | 1, 0x81, 0xFFFF, r2_struct), 0)
        seen_mini.update(trace_m)
        edge_mini.update(zip(trace_m, trace_m[1:]))

        trace_m.clear()
        self.assertEqual(call_fn(0x638DD778 | 1, 0x81, hdl, r2_struct), 1)
        seen_mini.update(trace_m)
        edge_mini.update(zip(trace_m, trace_m[1:]))

        mu.mem_write(0x64491361 + 0xF1, b"\x83")
        push_uipc_ack()
        logs.clear()
        trace_m.clear()
        self.assertEqual(call_fn(0x638DD778 | 1, 0x83, hdl, r2_struct), 1)
        seen_mini.update(trace_m)
        edge_mini.update(zip(trace_m, trace_m[1:]))
        self.assertIn((0x63F0EFD7, 0x83, 320, 240), logs)
        self.assertEqual(seen_mini, mini_pcs)
        self.assertTrue(all((s, t1) in edge_mini and (s, t2) in edge_mini for s, t1, t2 in mini_edges))

        # 2. MemAreaMSDebug_YC (0x638dd51c, S1C row): 54/54 insns, 4/4 branches
        mu.mem_write(0x64430587, b"\x00")
        trace_y.clear()
        self.assertEqual(call_fn(0x638DD51C | 1, 0x81, hdl, yc_rec, 3, stack_arg=1), 0)
        seen_yc.update(trace_y)
        edge_yc.update(zip(trace_y, trace_y[1:]))

        mu.mem_write(0x64430587, b"\x09")
        mu.mem_write(0x64491361 + 0xF1, b"\x81")
        trace_y.clear()
        call_fn(0x638DD51C | 1, 0x81, 0xFFFF, yc_rec, 3, stack_arg=1)
        seen_yc.update(trace_y)
        edge_yc.update(zip(trace_y, trace_y[1:]))

        trace_y.clear()
        self.assertEqual(call_fn(0x638DD51C | 1, 0x81, hdl, yc_rec, 3, stack_arg=0), 0)
        seen_yc.update(trace_y)
        edge_yc.update(zip(trace_y, trace_y[1:]))

        push_uipc_ack()
        logs.clear()
        trace_y.clear()
        self.assertEqual(call_fn(0x638DD51C | 1, 0x81, hdl, yc_rec, 3, stack_arg=1), 0)
        seen_yc.update(trace_y)
        edge_yc.update(zip(trace_y, trace_y[1:]))
        self.assertIn((0x63F0EF6B, 0x81, 1920, 1080), logs)
        self.assertEqual(seen_yc, yc_pcs)
        self.assertTrue(all((s, t1) in edge_yc and (s, t2) in edge_yc for s, t1, t2 in yc_edges))

        # 3. MemAreaMSDebug_RAW (0x638dd294): both tagged formats (0x63f0ee9d & 0x63f0eefe) + error/scaling paths
        mu.mem_write(0x64430587, b"\x00")
        trace_r.clear()
        self.assertEqual(call_fn(0x638DD294 | 1, 0x81, hdl, raw_rec, r2_struct, stack_arg=1), 0)
        seen_raw.update(trace_r)

        mu.mem_write(0x64430587, b"\x09")
        mu.mem_write(0x64491361 + 0xF1, b"\x81")
        trace_r.clear()
        self.assertEqual(call_fn(0x638DD294 | 1, 0x55, hdl, raw_rec, r2_struct, stack_arg=1), 0)
        seen_raw.update(trace_r)

        trace_r.clear()
        self.assertEqual(call_fn(0x638DD294 | 1, 0x81, 0xFFFF, raw_rec, r2_struct, stack_arg=1), 0)
        seen_raw.update(trace_r)

        mu.mem_write(0x64491361 + 0xF1, b"\x66")
        mu.mem_write(0x64491361 + 0xF6, b"\x00")
        mu.mem_write(raw_rec + 0x04, struct.pack("<6I", 256, 256, 0, 0, 256, 256))
        mu.mem_write(raw_rec + 0x2C, struct.pack("<4I", 0, 1, 0x1A000000, 0x03000000))
        for bpp, sa in ((0, 0), (1, 1), (2, 1), (4, 1)):
            mu.mem_write(raw_rec + 0x60, struct.pack("<I", bpp))
            push_uipc_ack()
            trace_r.clear()
            self.assertEqual(call_fn(0x638DD294 | 1, 0x66, hdl, raw_rec, r2_struct, stack_arg=sa), 1)
            seen_raw.update(trace_r)
        trace_r.clear()
        self.assertEqual(call_fn(0x638DD294 | 1, 0x66, hdl, raw_rec, r2_struct, stack_arg=1), 1)
        seen_raw.update(trace_r)

        mu.mem_write(0x64491361 + 0xF1, b"\x81")
        mu.mem_write(0x64491361 + 0xF6, b"\x01")
        mu.mem_write(r2_struct + 0x669E, struct.pack("<H", 0x1234))
        mu.mem_write(r2_struct + 0x6AAC, struct.pack("<I", 0x292))
        trace_r.clear()
        self.assertEqual(call_fn(0x638DD294 | 1, 0x81, hdl, raw_rec, r2_struct, stack_arg=1), 0)
        seen_raw.update(trace_r)

        mu.mem_write(r2_struct + 0x669E, struct.pack("<H", hdl2))
        mu.mem_write(raw_rec + 0x30, struct.pack("<I", 0))
        trace_r.clear()
        self.assertEqual(call_fn(0x638DD294 | 1, 0x81, hdl, raw_rec, r2_struct, stack_arg=1), 0)
        seen_raw.update(trace_r)

        mu.mem_write(raw_rec + 0x30, struct.pack("<I", 1))
        mu.mem_write(raw_rec + 0x60, struct.pack("<I", 0))
        call_fn(liro_fns["set_flg"], 0x16, 0x60)
        push_uipc_ack()
        logs.clear()
        trace_r.clear()
        self.assertEqual(call_fn(0x638DD294 | 1, 0x81, hdl, raw_rec, r2_struct, stack_arg=1), 1)
        seen_raw.update(trace_r)
        log_fmt_vas = [entry[0] for entry in logs]
        self.assertIn(0x63F0EE9D, log_fmt_vas)
        self.assertIn(0x63F0EEFE, log_fmt_vas)

        mu.mem_write(r2_struct + 0x669E, struct.pack("<H", 0xFFFF))
        trace_r.clear()
        self.assertEqual(call_fn(0x638DD294 | 1, 0x81, hdl, raw_rec, r2_struct, stack_arg=1), 0)
        seen_raw.update(trace_r)
        self.assertGreaterEqual(len(seen_raw), 224)

        # 4. S1C row 0x63940ad0 (Captuer_MemClose inner CloseUnit dmm_direct_call -> DECOMPILED)
        out_open = scratch + 0x1100
        self.assertEqual(call_fn(0x63D3679A | 1, hdl, 0, 0xFFFFFFFF, out_open), 0)
        self.assertEqual(call_fn(0x63940AD0 | 1, hdl, 5), 0)
        self.assertEqual(call_fn(0x63940AD0 | 1, 0xFFFF, 5), 0xFFFFFFFC)
        self.assertEqual(stub_hits, [])

    def test_s1c_92_scale_engine_spec_ready_and_75_decompiled_functions(self) -> None:
        harness = lv2.LinkedHarnessV2(self.tar_root)
        code_img = leaf.CodeImage(harness.img, AVCAM_BASE)
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = True

        for va, entry_va, size, w_kind in LV2_SR_ROWS:
            cfg = lv2.decode_local_cfg_v2(harness.img, md, entry_va, va + size)
            self.assertIsNotNone(cfg, f"{va:#x}: decode_local_cfg_v2 failed")
            local_pcs, req_edges, callees, cmp_imms, _ = cfg
            w_dict = {"kind": w_kind}
            if w_kind == "pointer-table":
                w_dict["slot"] = POINTER_TABLE_SLOTS[va]
            rep = harness.replay_function(
                md, entry_va, va + size, w_dict, local_pcs, req_edges, callees, cmp_imms
            )
            self.assertIsNotNone(rep, f"{va:#x}: LinkedHarnessV2 returned None")
            self.assertEqual(rep[0], "SPEC_READY", f"{va:#x}: expected SPEC_READY, got {rep[0]}")

        for va, entry_va, size, _w_kind in DAG_SR_ROWS:
            dag_contract = avcam_dag_specs.dag.derive_dag(
                code_img, entry_va, va + size, CODE_LOW, CODE_HIGH, avcam_dag_specs.dag.DagLimits()
            )
            proof = avcam_dag_specs.replay.prove(
                code_img,
                entry_va,
                va + size,
                seed=va,
                random_cases=avcam_dag_specs.RANDOM_CASES,
                limits=avcam_dag_specs.dag.DagLimits(),
                contract=dag_contract.contract,
            )
            self.assertEqual(len(proof.receipt_sha256), 64, f"{va:#x}: invalid DAG proof receipt")

        for va, entry_va, size, w_kind in LV2_DEC_ROWS:
            cfg = lv2.decode_local_cfg_v2(harness.img, md, entry_va, va + size)
            self.assertIsNotNone(cfg, f"{va:#x}: decode_local_cfg_v2 failed")
            local_pcs, req_edges, callees, cmp_imms, _ = cfg
            w_dict = {"kind": w_kind}
            if w_kind == "pointer-table":
                w_dict["slot"] = POINTER_TABLE_SLOTS[va]
            rep = harness.replay_function(
                md, entry_va, va + size, w_dict, local_pcs, req_edges, callees, cmp_imms
            )
            self.assertIsNotNone(rep, f"{va:#x}: LinkedHarnessV2 returned None")
            self.assertEqual(rep[0], "DECOMPILED", f"{va:#x}: expected DECOMPILED, got {rep[0]}")


if __name__ == "__main__":
    unittest.main()
