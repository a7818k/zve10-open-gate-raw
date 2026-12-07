"""Unicorn original-code replays for O1B DrvSGC window & script players (E8109).

Proves on original ILCE-6400 v2.00 av-cam.bin bytes (SHA-256 90d515cf..., ORIL
base 0x635c6000) with UC_CPU_ARM_CORTEX_A9 (UC_MODE_THUMB), hooking
0x635dc000..0x635e0000 and out-of-image addresses, and stub_hits == [] (NO
stubbed logger 0x6393ff0c):

1. 0x637899bc(_, drive) over drive IDs 0..255 returns exactly 13 header records.
2. 0x63789740(script_ptr) directly replays all 13 headers' +0x08/+0x0c and +0x18
   scripts, verifying all 144 0xfc0a1xxx (0xfc0a1304..0xfc0a1ed0) register writes
   in table order.
3. Ifmt_LnkSgc slot [3] (0x63783ca4) with [ARG+0] and [ARG+8] populated
   ([struct+0xc] == 0) completes cleanly without the E8101 0x63783dfc fault,
   and Img_imgSgc slot [3] (0x63784c9c) completes cleanly on all 7 +0x18 headers,
   both with stub_hits == [].
4. DrvSGC 0x63cda926 (0xfc0a1500) and 0x63cda9a6 (0xfc0a1520) window accessors
   replay cleanly with stub_hits == [].
"""

from __future__ import annotations

import hashlib
import struct
import unittest
from pathlib import Path
from typing import List, Optional, Tuple

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_MODE_THUMB, Uc
from unicorn.arm_const import (
    UC_ARM_REG_C1_C0_2,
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
MMIO_BASE = 0xFC000000
MMIO_SIZE = 0x00100000

LOOKUP = 0x637899BC
SCRIPT_PLAYER = 0x63789740
LNKSGC_CTOR = 0x63783B84
LNKSGC_SLOT3 = 0x63783CA4
IMGSGC_CTOR = 0x63784B9C
IMGSGC_SLOT3 = 0x63784C9C
DRVSGC_WIN_SET_1500 = 0x63CDA926
DRVSGC_WIN_BFI_1520 = 0x63CDA9A6

DRIVE_TO_HEADER_SPECIAL = {
    0x00: 0x6452CDEC,
    0x04: 0x6452C748,
    0x68: 0x6452C748,
    0x16: 0x6452D0D0,
    0x2B: 0x6452D0D0,
    0x17: 0x6452CB58,
    0x18: 0x6452CB58,
    0x1A: 0x6452C810,
    0x1C: 0x6452CC48,
    0x1D: 0x6452C680,
    0x1E: 0x6452CD10,
    0x38: 0x6452CEB4,
    0x3A: 0x6452C914,
    0x3F: 0x6452D1C0,
    0x56: 0x6452D1C0,
    0x47: 0x6452CF7C,
    0x58: 0x6452CF7C,
}
DEFAULT_HEADER = 0x6452C9DC
HEADERS = sorted(set(DRIVE_TO_HEADER_SPECIAL.values()) | {DEFAULT_HEADER})
IMGSGC_HEADERS = [0x6452C748, 0x6452C914, 0x6452CB58, 0x6452CC48, 0x6452CDEC, 0x6452CF7C, 0x6452D0D0]
LNKSGC_UNIT1_HEADERS = [0x6452D1C0]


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


class TestSyntheticDrvSgcWindow(unittest.TestCase):
    """Offline CI check verifying Cortex-A9 Thumb-2 DrvSGC window accessors without av-cam.bin."""

    def test_synthetic_drvsgc_window_1500_and_1520(self) -> None:
        # fn0: add.w r0, r0, #0xa0000; add.w r0, r0, #0x1500; str r1, [r0]; bx lr
        # fn1: add.w r0, r0, #0xa0000; add.w r0, r0, #0x1520; ldr r3, [r0]; bfi r3, r1, #0, #14; str r3, [r0]; bx lr
        code = bytes.fromhex(
            "00f52020"  # add.w r0, r0, #0xa0000
            "00f5a850"  # add.w r0, r0, #0x1500
            "0160"      # str r1, [r0]
            "7047"      # bx lr
            "00f52020"  # add.w r0, r0, #0xa0000
            "00f5a950"  # add.w r0, r0, #0x1520
            "0368"      # ldr r3, [r0]
            "61f30d03"  # bfi r3, r1, #0, #14
            "0360"      # str r3, [r0]
            "7047"      # bx lr
        )
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        mu.mem_map(0x10000000, 0x1000)
        mu.mem_map(0xFC0A1000, 0x1000)
        mu.mem_write(0x10000000, code)
        mu.mem_write(0xFC0A1520, struct.pack("<I", 0xABCD0000))

        mu.reg_write(UC_ARM_REG_R0, 0xFC000000)
        mu.reg_write(UC_ARM_REG_R1, 0x00000001)
        mu.reg_write(UC_ARM_REG_LR, 0x10000100 | 1)
        mu.emu_start(0x10000000 | 1, 0x10000100)
        self.assertEqual(struct.unpack("<I", bytes(mu.mem_read(0xFC0A1500, 4)))[0], 1)

        mu.reg_write(UC_ARM_REG_R0, 0xFC000000)
        mu.reg_write(UC_ARM_REG_R1, 0x00005678)
        mu.reg_write(UC_ARM_REG_LR, 0x10000100 | 1)
        mu.emu_start(0x1000000C | 1, 0x10000100)
        self.assertEqual(struct.unpack("<I", bytes(mu.mem_read(0xFC0A1520, 4)))[0], 0xABCD1678)


class TestDfeoutO1bDrvSgcWindowReplay(unittest.TestCase):
    """Original-code Unicorn replays for O1B DrvSGC window, header scripts, and slot [3] players."""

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

    def _u32_blob(self, va: int) -> int:
        return struct.unpack_from("<I", self.blob, va - ORIL_BASE)[0]

    def _script(self, va: int) -> List[Tuple[int, int]]:
        out: List[Tuple[int, int]] = []
        while True:
            addr = self._u32_blob(va + 8 * len(out))
            if addr == 0:
                break
            val = self._u32_blob(va + 8 * len(out) + 4)
            out.append((addr, val))
        return out

    def _new_vm(self, record_mmio_writes: bool = False) -> Tuple[Uc, List[int], List[Tuple[int, int]]]:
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
        mu.mem_map(MMIO_BASE, MMIO_SIZE)

        stub_hits: List[int] = []
        mmio_writes: List[Tuple[int, int]] = []

        def hook_code(uc: Uc, addr: int, size: int, user_data: object) -> None:
            if IMPORT_STUB_LO <= addr < IMPORT_STUB_HI or not (ORIL_BASE <= addr < IMAGE_MAP_END or addr == STOP_VA):
                stub_hits.append(addr)
                uc.emu_stop()

        mu.hook_add(UC_HOOK_CODE, hook_code)

        if record_mmio_writes:
            def hook_write(uc: Uc, access: int, addr: int, size: int, value: int, user_data: object) -> None:
                if MMIO_BASE <= addr < MMIO_BASE + MMIO_SIZE:
                    mmio_writes.append((addr, value & 0xFFFFFFFF))

            mu.hook_add(UC_HOOK_MEM_WRITE, hook_write)

        return mu, stub_hits, mmio_writes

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

    def test_lookup_returns_13_headers_zero_stubs(self) -> None:
        mu, stub_hits, _ = self._new_vm()
        seen = set()
        for drive in range(256):
            ret = self._call(mu, LOOKUP, 0, drive)
            self.assertEqual(stub_hits, [], hex(drive))
            self.assertEqual(ret, DRIVE_TO_HEADER_SPECIAL.get(drive, DEFAULT_HEADER), hex(drive))
            seen.add(ret)
        self.assertEqual(len(seen), 13)
        self.assertEqual(sorted(seen), HEADERS)

    def test_script_player_0x63789740_all_13_headers_144_fc0a1_regs(self) -> None:
        written_fc0a1 = set()
        for header in HEADERS:
            for off in (0x08, 0x0C, 0x18):
                ptr = self._u32_blob(header + off)
                if not (ORIL_BASE <= ptr < ORIL_BASE + len(self.blob)):
                    continue
                script = self._script(ptr)
                mu, stub_hits, mmio_writes = self._new_vm(record_mmio_writes=True)
                self._call(mu, SCRIPT_PLAYER, ptr)
                self.assertEqual(stub_hits, [], (hex(header), hex(off)))
                self.assertEqual(mmio_writes, script, (hex(header), hex(off)))
                if off in (0x08, 0x18):
                    for addr, _val in script:
                        if 0xFC0A1000 <= addr < 0xFC0A2000:
                            written_fc0a1.add(addr)
        self.assertEqual(len(written_fc0a1), 144)
        self.assertEqual(min(written_fc0a1), 0xFC0A1304)
        self.assertEqual(max(written_fc0a1), 0xFC0A1ED0)

    def test_lnksgc_slot3_completes_cleanly_zero_stubs(self) -> None:
        obj = SCRATCH_BASE
        arg = SCRATCH_BASE + 0x1000
        st = SCRATCH_BASE + 0x2000
        for inst, off, headers in ((0, 0x08, HEADERS), (1, 0x0C, LNKSGC_UNIT1_HEADERS)):
            for header in headers:
                script = self._script(self._u32_blob(header + off))
                mu, stub_hits, mmio_writes = self._new_vm(record_mmio_writes=True)
                mu.mem_write(obj + 8, struct.pack("<I", inst))
                self._call(mu, LNKSGC_CTOR, obj, inst, 0)
                self.assertEqual(stub_hits, [])
                mmio_writes.clear()

                # Populate [ARG+0] and [ARG+8] -> struct with [struct+0xc] == 0
                mu.mem_write(st, bytes(0x20))
                mu.mem_write(arg, struct.pack("<III", st, header, st))
                self._call(mu, LNKSGC_SLOT3, obj, arg)
                self.assertEqual(stub_hits, [], (inst, hex(header)))
                self.assertEqual(mmio_writes[: len(script)], script, (inst, hex(header)))

    def test_imgsgc_slot3_completes_cleanly_zero_stubs(self) -> None:
        obj = SCRATCH_BASE
        arg = SCRATCH_BASE + 0x1000
        st = SCRATCH_BASE + 0x2000
        for header in IMGSGC_HEADERS:
            script = self._script(self._u32_blob(header + 0x18))
            mu, stub_hits, mmio_writes = self._new_vm(record_mmio_writes=True)
            mu.mem_write(obj + 8, struct.pack("<I", 0))
            self._call(mu, IMGSGC_CTOR, obj, 0, 0)
            self.assertEqual(stub_hits, [])
            mmio_writes.clear()

            mu.mem_write(st, bytes(0x20))
            mu.mem_write(arg, struct.pack("<III", st, header, st))
            self._call(mu, IMGSGC_SLOT3, obj, arg)
            self.assertEqual(stub_hits, [], hex(header))
            self.assertEqual(mmio_writes[: len(script)], script, hex(header))

    def test_drvsgc_window_accessors_0x63cda926_and_0x63cda9a6(self) -> None:
        mu, stub_hits, _ = self._new_vm()
        self._call(mu, DRVSGC_WIN_SET_1500, 0xFC000000, 0x00000001)
        self.assertEqual(stub_hits, [])
        self.assertEqual(self._u32(mu, 0xFC0A1500), 0x00000001)

        mu.mem_write(0xFC0A1520, struct.pack("<I", 0xABCD0000))
        self._call(mu, DRVSGC_WIN_BFI_1520, 0xFC000000, 0x00005678)
        self.assertEqual(stub_hits, [])
        self.assertEqual(self._u32(mu, 0xFC0A1520), 0xABCD1678)


if __name__ == "__main__":
    unittest.main()
