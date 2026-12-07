"""Unicorn original-code replays for O1B SyncSeq frame sequencer (E8107).

Proves on original ILCE-6400 v2.00 av-cam.bin bytes (SHA-256 90d515cf..., ORIL
base 0x635c6000) with UC_CPU_ARM_CORTEX_A9 (UC_MODE_THUMB) and stub_hits == []:

1. 0x635c85f0 (SyncSeq_Setup) across [r1+4] == 1 (ext-trig enabled, single-frame
   [r0+0xa4] == 1 and multi-burst [r0+0xa4] > 1) and [r1+4] != 1 (ext-trig
   disabled), verifying 0xfc080038 interval, 0xfc0800f4 ext-trig,
   0xfc080028/0xfc080024, 0xfc080040..0x0fc, and 0xfc08006c/0x084/0x09c.
2. Pure-MMIO helpers: 0x63787104 (init), 0x63787180 (+0x024), 0x63cda80e
   (pulse +0x014/+0x028), 0x63cda826 (+0x104 W1C), 0x63cda83a (+0x110 W1C).
3. 0x63786fd0..0x63786fe6 (RdcW1 ctor) and all 23 SyncSeq leaf accessors
   0x63786ff0..0x63787100 covering all 23 0xfc080014..0xfc080114 registers.
4. 0x639a79c8 (diagnostic ring capture reading 0xfc080100..0xfc080114,
   0xfc01e000..0xfc01e018, 0xfc020028) in 4-binary linked execution with
   stub_hits == [], covering ring-enabled and ring-disabled branches.
"""

from __future__ import annotations

import hashlib
import struct
import unittest
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, UC_MODE_THUMB, Uc
from unicorn.arm_const import (
    UC_ARM_REG_C1_C0_2,
    UC_ARM_REG_C13_C0_3,
    UC_ARM_REG_CPSR,
    UC_ARM_REG_FPEXC,
    UC_ARM_REG_LR,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
    UC_CPU_ARM_CORTEX_A9,
)

from tests import test_avcam_s1b_liro_backup_commands as s1b_harness
from tests import test_avcam_s2_s2b_liro_linked_mmio_and_tags as s2b_harness

ORIL_BASE = 0x635C6000
AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STOP_VA = 0x62000000
STACK_BASE = 0x62100000
STACK_SIZE = 0x00020000
STACK_TOP = STACK_BASE + STACK_SIZE - 0x400
SCRATCH_BASE = 0x62200000
SCRATCH_SIZE = 0x00040000
IMPORT_STUB_LO = 0x635DC000
IMPORT_STUB_HI = 0x635E0000
IMAGE_MAP_END = 0x64900000


def _find_avcam_bin() -> Optional[Path]:
    repo_root = Path(__file__).resolve().parents[1]
    candidates = [
        repo_root
        / "firmware"
        / "extracted_a6400"
        / "firmware.tar_unpacked"
        / "0700_part_image"
        / "dev"
        / "nflasha3_unpacked"
        / "av-cam.bin",
        repo_root / "artifacts" / "qemu-a6400" / "capture-20261117" / "run" / "av-cam.bin",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _find_kmod_dir() -> Optional[Path]:
    repo_root = Path(__file__).resolve().parents[1]
    cand = (
        repo_root
        / "firmware"
        / "extracted_a6400"
        / "firmware.tar_unpacked"
        / "0700_part_image"
        / "dev"
        / "nflasha15_unpacked"
        / "kmod"
    )
    return cand if cand.is_dir() else None


class TestSyntheticSyncSeq(unittest.TestCase):
    """Offline CI check verifying Cortex-A9 Thumb-2 SyncSeq leaf write/read and W1C without av-cam.bin."""

    def test_synthetic_syncseq_leaf_and_w1c(self) -> None:
        # ldr r3, =0xFC080104; ldr r0, [r3]; str r0, [r3]; bx lr
        code = bytes.fromhex(
            "014b"  # ldr r3, [pc, #4] (0x10000008 -> 0xFC080104)
            "1868"  # ldr r0, [r3]
            "1860"  # str r0, [r3]
            "7047"  # bx lr
            "040108fc"
        )
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        mu.mem_map(0x10000000, 0x1000)
        mu.mem_map(0xFC080000, 0x1000)
        mu.mem_write(0x10000000, code)
        mu.mem_write(0xFC080104, struct.pack("<I", 0x000000A5))
        mu.reg_write(UC_ARM_REG_LR, 0x10000020 | 1)
        mu.emu_start(0x10000000 | 1, 0x10000020)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0xA5)
        self.assertEqual(struct.unpack("<I", bytes(mu.mem_read(0xFC080104, 4)))[0], 0xA5)


class TestDfeoutO1bSyncSeqReplay(unittest.TestCase):
    """Original-code Unicorn replays for O1B SyncSeq setup, helpers, RdcW1 ctor, and 23 leaf accessors."""

    blob: bytes = b""

    @classmethod
    def setUpClass(cls) -> None:
        p = _find_avcam_bin()
        if p is None:
            raise unittest.SkipTest("local av-cam.bin not present; skipping raw firmware replay")
        data = p.read_bytes()
        if hashlib.sha256(data).hexdigest() != AVCAM_SHA256:
            raise unittest.SkipTest("av-cam.bin SHA-256 mismatch")
        cls.blob = data

    def _new_vm(self) -> Tuple[Uc, List[int]]:
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        cpacr = mu.reg_read(UC_ARM_REG_C1_C0_2)
        mu.reg_write(UC_ARM_REG_C1_C0_2, cpacr | 0x00F00000)
        mu.reg_write(UC_ARM_REG_FPEXC, 0x40000000)

        mu.mem_map(ORIL_BASE, IMAGE_MAP_END - ORIL_BASE)
        mu.mem_write(ORIL_BASE, self.blob)
        mu.mem_map(STOP_VA, 0x1000)
        mu.mem_map(STACK_BASE, STACK_SIZE)
        mu.mem_map(SCRATCH_BASE, SCRATCH_SIZE)
        mu.mem_map(0xFC080000, 0x1000)

        stub_hits: List[int] = []

        def hook_code(uc: Uc, addr: int, size: int, user_data: object) -> None:
            if IMPORT_STUB_LO <= addr < IMPORT_STUB_HI or not (ORIL_BASE <= addr < IMAGE_MAP_END or addr == STOP_VA):
                stub_hits.append(addr)
                uc.emu_stop()

        mu.hook_add(UC_HOOK_CODE, hook_code)
        return mu, stub_hits

    @staticmethod
    def _call(mu: Uc, va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
        mu.reg_write(UC_ARM_REG_CPSR, 0x10 | 0x20)
        mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
        mu.reg_write(UC_ARM_REG_LR, STOP_VA | 1)
        mu.reg_write(UC_ARM_REG_R0, r0)
        mu.reg_write(UC_ARM_REG_R1, r1)
        mu.reg_write(UC_ARM_REG_R2, r2)
        mu.reg_write(UC_ARM_REG_R3, r3)
        mu.emu_start(va | 1, STOP_VA, timeout=2_000_000, count=200_000)
        return mu.reg_read(UC_ARM_REG_R0)

    @staticmethod
    def _u32(mu: Uc, addr: int) -> int:
        return struct.unpack("<I", bytes(mu.mem_read(addr, 4)))[0]

    def test_syncseq_setup_ext_trig_single_and_multi_burst(self) -> None:
        # Case A: [r1+4] == 1 (ext-trig enabled), single-frame [r0+0xa4] == 1
        mu, stub_hits = self._new_vm()
        mu.mem_write(0x641E411C, struct.pack("<I", 72))
        r0_buf = SCRATCH_BASE
        r1_buf = SCRATCH_BASE + 0x200
        mu.mem_write(r0_buf + 0x38, struct.pack("<II", 3120, 385))
        mu.mem_write(r0_buf + 0x18, struct.pack("<H", 1))
        mu.mem_write(r0_buf + 0xA4, struct.pack("<H", 1))
        mu.mem_write(r1_buf + 0x00, struct.pack("<I", 0))
        mu.mem_write(r1_buf + 0x04, struct.pack("<I", 1))
        mu.mem_write(r1_buf + 0x0C, struct.pack("<I", 15619))
        mu.mem_write(r1_buf + 0x10, struct.pack("<d", 1000.0 / 59.94))

        self._call(mu, 0x635C85F0, r0_buf, r1_buf)
        self.assertEqual(stub_hits, [])
        self.assertEqual(self._u32(mu, 0xFC080038), 0x00125430)
        self.assertEqual(self._u32(mu, 0xFC0800F4), 0x00012B58)
        self.assertEqual(self._u32(mu, 0xFC080028), 0x00FFFFFC)
        self.assertEqual(self._u32(mu, 0xFC080024), 0)
        for off in (0x40, 0x58, 0x70, 0x88, 0xB8, 0xC8, 0xD8, 0xE8, 0xF8, 0xFC):
            self.assertEqual(self._u32(mu, 0xFC080000 + off), 0)
        self.assertEqual(self._u32(mu, 0xFC08006C), 0x10)
        self.assertEqual(self._u32(mu, 0xFC080084), 0x10)
        self.assertEqual(self._u32(mu, 0xFC08009C), 0x10)

        # Case B: [r1+4] == 1 (ext-trig enabled), multi-burst [r0+0xa4] == 3, [sb+0x14] != 0
        mu, stub_hits = self._new_vm()
        mu.mem_write(0x641E411C, struct.pack("<I", 72))
        factor_tbl = SCRATCH_BASE + 0x400
        mu.mem_write(factor_tbl, struct.pack("<III", 1, 2, 3))
        # drv=0 -> sb = 0x641e4190; set [sb+0x14] = factor_tbl
        mu.mem_write(0x641E4190 + 0x14, struct.pack("<I", factor_tbl))
        mu.mem_write(r0_buf + 0x38, struct.pack("<II", 3120, 385))
        mu.mem_write(r0_buf + 0x18, struct.pack("<H", 1))
        mu.mem_write(r0_buf + 0xA4, struct.pack("<H", 3))
        mu.mem_write(r1_buf + 0x00, struct.pack("<I", 0))
        mu.mem_write(r1_buf + 0x04, struct.pack("<I", 1))
        mu.mem_write(r1_buf + 0x0C, struct.pack("<I", 20000))
        mu.mem_write(r1_buf + 0x10, struct.pack("<d", 1000.0 / 59.94))

        self._call(mu, 0x635C85F0, r0_buf, r1_buf)
        self.assertEqual(stub_hits, [])
        self.assertEqual(self._u32(mu, 0xFC080038), 0x00125430)
        self.assertEqual(self._u32(mu, 0xFC0800F8), 3)
        self.assertEqual(self._u32(mu, 0xFC0800FC), 1)
        self.assertEqual(self._u32(mu, 0x641E4118), 2)
        for off in (0x40, 0x58, 0x70, 0x88, 0xB8, 0xC8, 0xD8, 0xE8):
            self.assertEqual(self._u32(mu, 0xFC080000 + off), 1)
        self.assertEqual(self._u32(mu, 0xFC08006C), 3120 * 1)
        self.assertEqual(self._u32(mu, 0xFC080084), 3120 * 2)
        self.assertEqual(self._u32(mu, 0xFC08009C), 3120 * 3)

        # Case C: [r1+4] != 1 (ext-trig disabled)
        mu, stub_hits = self._new_vm()
        mu.mem_write(0x641E411C, struct.pack("<I", 72))
        mu.mem_write(r0_buf + 0x38, struct.pack("<II", 3120, 385))
        mu.mem_write(r0_buf + 0x18, struct.pack("<H", 1))
        mu.mem_write(r0_buf + 0xA4, struct.pack("<H", 3))
        mu.mem_write(r1_buf + 0x00, struct.pack("<I", 0))
        mu.mem_write(r1_buf + 0x04, struct.pack("<I", 0))
        mu.mem_write(r1_buf + 0x0C, struct.pack("<I", 15619))
        mu.mem_write(r1_buf + 0x10, struct.pack("<d", 1000.0 / 59.94))

        self._call(mu, 0x635C85F0, r0_buf, r1_buf)
        self.assertEqual(stub_hits, [])
        self.assertEqual(self._u32(mu, 0xFC080038), 0x00125430)
        self.assertEqual(self._u32(mu, 0xFC080028), 0x00FFFFFC)
        for off in (0x24, 0x40, 0x58, 0x70, 0x88, 0xB8, 0xC8, 0xD8, 0xE8, 0xF4, 0xF8, 0xFC):
            self.assertEqual(self._u32(mu, 0xFC080000 + off), 0)

    def test_pure_mmio_helpers(self) -> None:
        mu, stub_hits = self._new_vm()
        mu.mem_write(0xFC08001C, struct.pack("<I", 0xAABBCCDD))
        self._call(mu, 0x63787104, 0x12345678)
        self.assertEqual(stub_hits, [])
        for off in (0x3C, 0x54, 0x6C, 0x84, 0x9C, 0xB4, 0xC4, 0xD4, 0xE4, 0xF4):
            self.assertEqual(self._u32(mu, 0xFC080000 + off), 0x10)
        self.assertEqual(self._u32(mu, 0xFC08001C), 0xAA00CCDD)
        self.assertEqual(self._u32(mu, 0xFC080020), 0x00FFFFF0)

        # 0x63787180 writes [0x641e4118] to +0x024
        mu.mem_write(0x641E4118, struct.pack("<I", 0x00000002))
        self._call(mu, 0x63787180)
        self.assertEqual(stub_hits, [])
        self.assertEqual(self._u32(mu, 0xFC080024), 2)

        # 0x63cda80e pulses +0x014 = 1, +0x028 = 0x40, +0x014 = 0
        self._call(mu, 0x63CDA80E)
        self.assertEqual(stub_hits, [])
        self.assertEqual(self._u32(mu, 0xFC080014), 0)
        self.assertEqual(self._u32(mu, 0xFC080028), 0x40)

        # 0x63cda826 (+0x104 W1C) and 0x63cda83a (+0x110 W1C)
        mu.mem_write(0xFC080104, struct.pack("<I", 0xCAFE0104))
        self.assertEqual(self._call(mu, 0x63CDA826), 0xCAFE0104)
        self.assertEqual(stub_hits, [])
        self.assertEqual(self._u32(mu, 0xFC080104), 0xCAFE0104)

        mu.mem_write(0xFC080110, struct.pack("<I", 0xCAFE0110))
        self.assertEqual(self._call(mu, 0x63CDA83A), 0xCAFE0110)
        self.assertEqual(stub_hits, [])
        self.assertEqual(self._u32(mu, 0xFC080110), 0xCAFE0110)

    def test_rdcw1_ctor_and_all_23_leaf_accessors(self) -> None:
        mu, stub_hits = self._new_vm()
        obj = SCRATCH_BASE + 0x1000
        ret = self._call(mu, 0x63786FD0, obj)
        self.assertEqual(stub_hits, [])
        self.assertEqual(ret, obj)
        self.assertEqual(self._u32(mu, obj), 0x644FB148)
        self.assertEqual(self._u32(mu, obj + 4), 0xFC000000)

        writers = [
            (0x63786FF0, 0xFC080114, 0x00000100),
            (0x63786FFC, 0xFC080014, 0x00000001),
            (0x63787008, 0xFC080024, 0x00000002),
            (0x63787014, 0xFC080028, 0x00000040),
            (0x63787020, 0xFC080040, 0x00000003),
            (0x6378702C, 0xFC080058, 0x00000004),
            (0x63787038, 0xFC08006C, 0x00000011),
            (0x63787044, 0xFC080070, 0x00000005),
            (0x63787050, 0xFC080084, 0x00000012),
            (0x6378705C, 0xFC080088, 0x00000006),
            (0x63787068, 0xFC08009C, 0x00000013),
            (0x63787074, 0xFC0800B8, 0x00000007),
            (0x63787080, 0xFC0800C8, 0x00000008),
            (0x6378708C, 0xFC0800D8, 0x00000009),
            (0x63787098, 0xFC0800E8, 0x0000000A),
            (0x637870A4, 0xFC0800F4, 0x00012AC8),
            (0x637870B0, 0xFC0800F8, 0x0000000B),
            (0x637870BC, 0xFC0800FC, 0x0000000C),
            (0x637870C8, 0xFC080104, 0x0000000D),
            (0x637870E0, 0xFC080108, 0x0000000E),
            (0x637870EC, 0xFC080110, 0x0000000F),
        ]
        for fn, mmio, val in writers:
            self._call(mu, fn, val)
            self.assertEqual(stub_hits, [])
            self.assertEqual(self._u32(mu, mmio), val)

        self.assertEqual(self._call(mu, 0x637870D4), 0x0000000E)
        self.assertEqual(self._call(mu, 0x637870F8), 0x00000100)
        self.assertEqual(stub_hits, [])


class TestDfeoutO1bDiagRingLinkedReplay(unittest.TestCase):
    """4-binary linked Unicorn replay for 0x639a79c8 diagnostic ring capture (E8107)."""

    img: bytes = b""
    uipc_raw: bytes = b""
    liro_raw: bytes = b""
    backup_raw: bytes = b""
    preset_raw: bytes = b""

    @classmethod
    def setUpClass(cls) -> None:
        p = _find_avcam_bin()
        kmod = _find_kmod_dir()
        if p is None or kmod is None:
            raise unittest.SkipTest("local av-cam.bin / kmod not present; skipping linked replay")
        cls.img = p.read_bytes()
        cls.uipc_raw = (kmod / "osal_uipc.ko").read_bytes()
        cls.liro_raw = (kmod / "liro.ko").read_bytes()
        cls.backup_raw = (kmod / "backup.ko").read_bytes()
        cls.preset_raw = b"\x00" * 0x10000
        for raw, expected in (
            (cls.img, AVCAM_SHA256),
            (cls.uipc_raw, s1b_harness.OSAL_UIPC_SHA256),
            (cls.liro_raw, s1b_harness.LIRO_KO_SHA256),
            (cls.backup_raw, s1b_harness.BACKUP_KO_SHA256),
        ):
            if hashlib.sha256(raw).hexdigest() != expected:
                raise unittest.SkipTest("Firmware SHA-256 mismatch")

    def _build_linked_vm(self) -> Tuple[Uc, List[int], int]:
        s2b_cls = s2b_harness.OriginalFirmwareS2bLiroLinkedTests
        s2b_cls.img = self.img
        s2b_cls.uipc_raw = self.uipc_raw
        s2b_cls.liro_raw = self.liro_raw
        s2b_cls.backup_raw = self.backup_raw
        s2b_cls.preset_raw = self.preset_raw
        return s2b_cls._build_vm()

    def test_diag_ring_capture_0x639a79c8_reachable_branches(self) -> None:
        # Branch 1: ring enabled (level 5), captures 0xfc080100..0xfc080114, 0xfc01e000..0xfc01e018, 0xfc020028
        mu, stub_hits, scratch = self._build_linked_vm()
        ring_buf = scratch + 0x4000
        ring_ctrl = struct.unpack("<I", mu.mem_read(0x6454FC64, 4))[0]
        mu.mem_write(ring_ctrl + 0x2C, b"\x05" * 256)
        s2b_harness.OriginalFirmwareS2bLiroLinkedTests._call_raw(mu, 0x639A76B0 | 1, ring_buf, 0xC000, 0)
        s2b_harness.OriginalFirmwareS2bLiroLinkedTests._call_raw(mu, 0x639A7544 | 1, 1)

        for idx, off in enumerate((0x100, 0x104, 0x108, 0x10C, 0x110, 0x114)):
            mu.mem_write(0xFC080000 + off, struct.pack("<I", 0xCAFE0800 + idx))
        for idx, off in enumerate((0x000, 0x004, 0x008, 0x00C, 0x010, 0x018)):
            mu.mem_write(0xFC01E000 + off, struct.pack("<I", 0xCAFE01E0 + idx))
        mu.mem_write(0xFC020028, struct.pack("<I", 0xCAFE0200))

        s2b_harness.OriginalFirmwareS2bLiroLinkedTests._call_raw(mu, 0x639A79C8 | 1, 0, 0)
        self.assertEqual(stub_hits, [])

        raw_ring = bytes(mu.mem_read(ring_buf, 0xC000))
        captured = {
            (tag, val)
            for off in range(0, 0xC000, 12)
            for _ts, tag, val in [struct.unpack_from("<III", raw_ring, off)]
            if (tag, val) != (0, 0)
        }
        expected_pairs = [
            (0x0100A007, 0xCAFE0800),
            (0x0104A007, 0xCAFE0801),
            (0x0108A007, 0xCAFE0802),
            (0x010CA007, 0xCAFE0803),
            (0x0110A007, 0xCAFE0804),
            (0x0114A007, 0xCAFE0805),
            (0xE000A107, 0xCAFE01E0),
            (0xE004A107, 0xCAFE01E1),
            (0xE008A107, 0xCAFE01E2),
            (0xE00CA107, 0xCAFE01E3),
            (0xE010A107, 0xCAFE01E4),
            (0xE018A107, 0xCAFE01E5),
            (0x0028A207, 0xCAFE0200),
        ]
        for pair in expected_pairs:
            self.assertIn(pair, captured)

        # Branch 2: ring disabled (level 0), zero records emitted, stub_hits == []
        mu2, stub_hits2, scratch2 = self._build_linked_vm()
        ring_buf2 = scratch2 + 0x4000
        ring_ctrl2 = struct.unpack("<I", mu2.mem_read(0x6454FC64, 4))[0]
        mu2.mem_write(ring_ctrl2 + 0x2C, b"\x00" * 256)
        s2b_harness.OriginalFirmwareS2bLiroLinkedTests._call_raw(mu2, 0x639A76B0 | 1, ring_buf2, 0xC000, 0)
        s2b_harness.OriginalFirmwareS2bLiroLinkedTests._call_raw(mu2, 0x639A7544 | 1, 1)
        s2b_harness.OriginalFirmwareS2bLiroLinkedTests._call_raw(mu2, 0x639A79C8 | 1, 0, 0)
        self.assertEqual(stub_hits2, [])
        self.assertEqual(bytes(mu2.mem_read(ring_buf2, 0x100)), b"\x00" * 0x100)


if __name__ == "__main__":
    unittest.main()
