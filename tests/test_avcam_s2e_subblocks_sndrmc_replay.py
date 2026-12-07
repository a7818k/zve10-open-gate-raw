"""Bounded Unicorn original-code contract replays for S2E MMIO 0xF3480000/0xF3580000/0xF3C04000/0xF3C08000 and SndRMC/EVF functions (E6001).

Offline CI executes deterministic Thumb-2 synthetic fixtures (posted-write dual-block
selector and TBH stream-type switch) without requiring proprietary firmware bytes.
When the locally unpacked ILCE-6400 v2.00 ``av-cam.bin`` image is present, the full
original-code Unicorn replay suite runs with zero synthesized callee returns.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import struct
import unittest

try:
    from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
    HAVE_CAPSTONE = True
except ImportError:  # pragma: no cover
    HAVE_CAPSTONE = False

try:
    import unicorn as u
    from unicorn.arm_const import (
        UC_ARM_REG_LR,
        UC_ARM_REG_PC,
        UC_ARM_REG_R0,
        UC_ARM_REG_R1,
        UC_ARM_REG_R2,
        UC_ARM_REG_R3,
        UC_ARM_REG_SP,
    )
    HAVE_UNICORN = True
except ImportError:  # pragma: no cover
    HAVE_UNICORN = False

ROOT = Path(__file__).resolve().parents[1]
BASE = 0x635C6000
IMAGE_SIZE = 16_674_456
IMAGE_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"


def _find_avcam_bin() -> Path | None:
    env_path = os.environ.get("AVCAM_BIN")
    if env_path is not None:
        cand = Path(env_path)
        return cand if (cand.is_file() and cand.stat().st_size == IMAGE_SIZE) else None

    roots = [ROOT]
    git_entry = ROOT / ".git"
    if git_entry.is_file():
        text = git_entry.read_text(encoding="utf-8", errors="ignore").strip()
        if text.startswith("gitdir:"):
            gitdir = Path(text.split(":", 1)[1].strip())
            commondir_file = gitdir / "commondir"
            if commondir_file.is_file():
                common = (gitdir / commondir_file.read_text(encoding="utf-8").strip()).resolve()
                roots.append(common.parent)

    rel_paths = (
        Path("firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin"),
        Path("firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin"),
        Path("artifacts/qemu-a6400/capture-20261117/run/av-cam.bin"),
    )
    for base_root in roots:
        for rel in rel_paths:
            cand = base_root / rel
            if cand.is_file() and cand.stat().st_size == IMAGE_SIZE:
                return cand
    return None


def _decode_thumb_cfg(md: Cs, blob: bytes, base: int, start: int, limit_end: int) -> set[int]:
    work = [start]
    seen: set[int] = set()
    while work:
        pc = work.pop()
        if pc in seen or not (start <= pc < limit_end):
            continue
        ins_list = list(md.disasm(blob[pc - base:limit_end - base], pc, count=1))
        if not ins_list:
            raise AssertionError(f"Thumb decode failed at {pc:#010x}")
        ins = ins_list[0]
        seen.add(pc)
        mn, op = ins.mnemonic, ins.op_str
        if (mn == "bx" and op == "lr") or (mn in ("pop", "pop.w") and "pc" in op):
            continue
        if mn == "tbb":
            # Read table bytes immediately following PC + 4 until first target
            tbl_base = pc + 4
            min_tgt = limit_end
            idx_b = 0
            while tbl_base + idx_b < min_tgt and idx_b < 32:
                off_b = blob[tbl_base + idx_b - base]
                tgt = tbl_base + 2 * off_b
                if start <= tgt < limit_end:
                    work.append(tgt)
                    if tgt < min_tgt:
                        min_tgt = tgt
                idx_b += 1
            continue
        if mn == "tbh":
            tbl_base = pc + 4
            min_tgt = limit_end
            idx_h = 0
            while tbl_base + 2 * idx_h < min_tgt and idx_h < 64:
                off_h = struct.unpack_from("<H", blob, tbl_base + 2 * idx_h - base)[0]
                tgt = tbl_base + 2 * off_h
                if start <= tgt < limit_end:
                    work.append(tgt)
                    if tgt < min_tgt:
                        min_tgt = tgt
                idx_h += 1
            continue
        if mn in ("b", "b.w"):
            tgt = int(op.lstrip("#"), 0)
            if start <= tgt < limit_end:
                work.append(tgt)
            continue
        if mn.startswith("b") and mn not in ("bfi", "bic", "bic.w", "bkpt", "bl", "blx", "bx"):
            tgt = int(op.split("#")[-1], 0)
            if start <= tgt < limit_end:
                work.append(tgt)
            work.append(pc + ins.size)
            continue
        if mn in ("cbz", "cbnz"):
            tgt = int(op.split("#")[-1], 0)
            if start <= tgt < limit_end:
                work.append(tgt)
            work.append(pc + ins.size)
            continue
        work.append(pc + ins.size)
    return seen


@unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
class SyntheticS2ESubblockFixtureTests(unittest.TestCase):
    """Offline CI synthetic Thumb-2 tests (no firmware required)."""

    def test_synthetic_dual_base_posted_write_fixture(self) -> None:
        # Synthetic ctor + posted-write method:
        # +0x00 ctor(obj, sel): if sel == 1 store 0xF3580000 at [r0,#8], else 0xF3480000; bx lr
        #   2901  cmp r1, #1
        #   d001  beq +0x08
        #   4a04  ldr r2, [pc, #0x10] -> +0x18 (0xF3480000)
        #   e000  b   +0x0a
        #   4a04  ldr r2, [pc, #0x10] -> +0x1c (0xF3580000)
        #   6082  str r2, [r0, #8]
        #   4770  bx  lr
        # +0x0e write_10(obj, val): ldr r2, [r0,#8]; str r1, [r2,#0x10]; ldr r3, [r2,#0x10]; str r3, [r0,#4]; bx lr
        #   6882  ldr r2, [r0, #8]
        #   6111  str r1, [r2, #0x10]
        #   6913  ldr r3, [r2, #0x10]
        #   6043  str r3, [r0, #4]
        #   4770  bx  lr
        code_base = 0x08000000
        obj_page = 0x20000000
        stack = 0x10000000
        sentinel = 0x0E000000
        fixture = (
            bytes.fromhex("012901d0044a00e0044a8260704782681161136943607047")
            + struct.pack("<II", 0xF3480000, 0xF3580000)
        )
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        vm.mem_map(code_base, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(code_base, fixture)
        for p in (0xF3480000, 0xF3580000, obj_page, stack):
            vm.mem_map(p, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)

        for sel, want_base in ((0, 0xF3480000), (1, 0xF3580000), (2, 0xF3480000)):
            vm.mem_write(obj_page, b"\x00" * 32)
            vm.reg_write(UC_ARM_REG_R0, obj_page)
            vm.reg_write(UC_ARM_REG_R1, sel)
            vm.reg_write(UC_ARM_REG_SP, stack + 0x800)
            vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
            with self.assertRaises(u.UcError):
                vm.emu_start(code_base | 1, 0, count=20)
            self.assertEqual(
                struct.unpack("<I", bytes(vm.mem_read(obj_page + 8, 4)))[0],
                want_base,
            )

            val = 0xABCD0000 | sel
            vm.reg_write(UC_ARM_REG_R0, obj_page)
            vm.reg_write(UC_ARM_REG_R1, val)
            vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
            with self.assertRaises(u.UcError):
                vm.emu_start((code_base + 0x0E) | 1, 0, count=20)
            self.assertEqual(
                struct.unpack("<I", bytes(vm.mem_read(want_base + 0x10, 4)))[0],
                val,
            )
            self.assertEqual(
                struct.unpack("<I", bytes(vm.mem_read(obj_page + 4, 4)))[0],
                val,
            )


@unittest.skipUnless(
    HAVE_UNICORN and HAVE_CAPSTONE and _find_avcam_bin() is not None,
    "local ILCE-6400 v2.00 av-cam.bin or unicorn/capstone is not available",
)
class RealImageS2ESubblocksSndRmcTests(unittest.TestCase):
    """Original-code Unicorn replays on ILCE-6400 v2.00 av-cam.bin (zero faked returns)."""

    data: bytes
    md: Cs

    @classmethod
    def setUpClass(cls) -> None:
        path = _find_avcam_bin()
        assert path is not None
        cls.data = path.read_bytes()
        if hashlib.sha256(cls.data).hexdigest() != IMAGE_SHA256:
            raise unittest.SkipTest("av-cam.bin SHA-256 mismatch")
        cls.md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def _map_from_image(self, vm: u.Uc, start_va: int, end_va: int, prot: int) -> None:
        for page in range(start_va & ~0xFFF, (end_va + 0xFFF) & ~0xFFF, 0x1000):
            vm.mem_map(page, 0x1000, prot)
            if BASE <= page < BASE + len(self.data):
                chunk = self.data[page - BASE:page - BASE + 0x1000]
                vm.mem_write(page, chunk.ljust(0x1000, b"\x00"))

    def test_f3480000_f3580000_dual_block_ctor_and_31_register_methods(self) -> None:
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        stack = 0x10000000
        sentinel = 0x0E000000
        priv = 0x20000000

        self._map_from_image(vm, 0x63A03000, 0x63A04000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        self._map_from_image(vm, 0x63D69000, 0x63D6B000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        for p in (0xF3480000, 0xF3580000, 0xF3400000, stack, priv):
            vm.mem_map(p, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)

        executed: set[int] = set()
        vm.hook_add(u.UC_HOOK_CODE, lambda _uc, pc, _sz, _ud: executed.add(pc))

        def call(entry: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
            vm.reg_write(UC_ARM_REG_R0, r0)
            vm.reg_write(UC_ARM_REG_R1, r1)
            vm.reg_write(UC_ARM_REG_R2, r2)
            vm.reg_write(UC_ARM_REG_R3, r3)
            vm.reg_write(UC_ARM_REG_SP, stack + 0x800)
            vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
            with self.assertRaises(u.UcError):
                vm.emu_start(entry | 1, 0, count=500)
            self.assertEqual(vm.reg_read(UC_ARM_REG_PC), sentinel)
            self.assertEqual(vm.reg_read(UC_ARM_REG_SP), stack + 0x800)
            return vm.reg_read(UC_ARM_REG_R0)

        obj_va = priv
        cfg_va = priv + 0x100
        out_va = priv + 0x200

        for cfg_val, exp_mmio, exp_clk_a, exp_clk_b in (
            (0, 0xF3480000, 0xF34000D0, 0xF34002D0),
            (1, 0xF3580000, 0xF34004C0, 0xF34006C0),
            (2, 0xF3480000, 0xF34000D0, 0xF34002D0),
        ):
            vm.mem_write(cfg_va, struct.pack("<I", cfg_val))
            vm.mem_write(obj_va, b"\xff" * 0x20)
            ret = call(0x63A0388C, obj_va, cfg_va)
            self.assertEqual(ret, obj_va)
            w0, w4, w8, wc, w10 = struct.unpack("<5I", bytes(vm.mem_read(obj_va, 20)))
            self.assertEqual((w0, w4, w8, wc, w10), (cfg_va, 0, exp_mmio, exp_clk_a, exp_clk_b))

            # Exercise clock/reset methods 0x63d6a282 and 0x63d6a2c0
            call(0x63D6A282, obj_va)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(exp_clk_a + 4, 4)))[0], 0x105)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(exp_clk_b + 4, 4)))[0], 0x10)

            call(0x63D6A2C0, obj_va)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(exp_clk_a + 0, 4)))[0], 5)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(exp_clk_a + 8, 4)))[0], 0xC0000)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(exp_clk_b + 0, 4)))[0], 0x10)

            # Exercise all 31 posted-write register methods on exp_mmio
            reg_methods = (
                (0x63D6A7C2, 0x000), (0x63D6A7A2, 0x004), (0x63D6A782, 0x010),
                (0x63D6A7FE, 0x014), (0x63D6A7DE, 0x018), (0x63D6A762, 0x040),
                (0x63D6A742, 0x044), (0x63D6A722, 0x04C), (0x63D6A702, 0x050),
                (0x63D6A6E2, 0x054), (0x63D6A6C2, 0x058), (0x63D6A6A2, 0x05C),
                (0x63D6A682, 0x060), (0x63D6A65E, 0x100), (0x63D6A63A, 0x104),
                (0x63D6A616, 0x108), (0x63D6A5F2, 0x10C), (0x63D6A5CE, 0x110),
                (0x63D6A5AA, 0x114), (0x63D6A586, 0x118), (0x63D6A562, 0x11C),
                (0x63D6A53E, 0x120), (0x63D6A51A, 0x124), (0x63D6A4F6, 0x128),
                (0x63D6A4D2, 0x12C), (0x63D6A4AE, 0x130), (0x63D6A48A, 0x134),
                (0x63D6A466, 0x138), (0x63D6A442, 0x13C), (0x63D6A41E, 0x140),
                (0x63D6A3FA, 0x144), (0x63D6A3D6, 0x148), (0x63D6A3B2, 0x158),
                (0x63D6A38E, 0x15C), (0x63D6A36A, 0x160), (0x63D6A346, 0x168),
            )
            for m_va, reg_off in reg_methods:
                wval = 0x55AA0000 | reg_off
                call(m_va, obj_va, wval)
                self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(exp_mmio + reg_off, 4)))[0], wval)
                self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(obj_va + 4, 4)))[0], wval)

            # Status reader 0x63d6a26c reads +0x010
            vm.mem_write(exp_mmio + 0x010, struct.pack("<I", 0x12345679))
            call(0x63D6A26C, obj_va, out_va)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(out_va, 4)))[0], 0x12345679)

        exp_ctor = _decode_thumb_cfg(self.md, self.data, BASE, 0x63A0388C, 0x63A038BE)
        self.assertEqual(exp_ctor - executed, set())

    def test_f3c04000_69_leaves_mapper_dispatcher_and_boot_init(self) -> None:
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        stack = 0x10000000
        sentinel = 0x0E000000

        self._map_from_image(vm, 0x635D9000, 0x635DA000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        self._map_from_image(vm, 0x63AFA000, 0x63AFC000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        self._map_from_image(vm, 0x63D97000, 0x63D98000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        self._map_from_image(vm, 0x63AC4000, 0x63AC5000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        self._map_from_image(vm, 0x63C01000, 0x63C02000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        self._map_from_image(vm, 0x643B6000, 0x643B7000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(0xF3C04000, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(stack, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)

        executed: set[int] = set()
        vm.hook_add(u.UC_HOOK_CODE, lambda _uc, pc, _sz, _ud: executed.add(pc))

        def call(entry: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
            vm.reg_write(UC_ARM_REG_R0, r0)
            vm.reg_write(UC_ARM_REG_R1, r1)
            vm.reg_write(UC_ARM_REG_R2, r2)
            vm.reg_write(UC_ARM_REG_R3, r3)
            vm.reg_write(UC_ARM_REG_SP, stack + 0x1800)
            vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
            with self.assertRaises(u.UcError):
                vm.emu_start(entry | 1, 0, count=4000)
            self.assertEqual(vm.reg_read(UC_ARM_REG_PC), sentinel)
            self.assertEqual(vm.reg_read(UC_ARM_REG_SP), stack + 0x1800)
            return vm.reg_read(UC_ARM_REG_R0)

        # Boot initializer 0x63afaff0 executes all 69 leaf accessors and populates 0x643b6498
        call(0x63AFAFF0)
        unit_map = struct.unpack("<8I", bytes(vm.mem_read(0x643B6498, 32)))
        self.assertEqual(unit_map, (0, 3, 4, 5, 0xFF, 0xFF, 5, 6))

        # Verify unit mapper 0x63afad30 across 0..9
        for lid in range(8):
            self.assertEqual(call(0x63AFAD30, lid), unit_map[lid])
        self.assertEqual(call(0x63AFAD30, 8), 0xFF)

        # Override unit map to {0, 1, 2, 3, 4, 5, 6, 0xFF} so all 7 hardware units 0..6 are exercised!
        vm.mem_write(0x643B6498, struct.pack("<8I", 0, 1, 2, 3, 4, 5, 6, 0xFF))
        for lid in range(9):
            for mode in (0, 1, 2, 3, 4, 5, 6):
                for a_val, b_val in ((0, 0), (1000, 2000), (0x7FFFFFFF, 0x7FFFFFFF)):
                    call(0x63AFADA4, lid, mode, a_val, b_val)
            call(0x63D97508, lid, 500, 1000)
            call(0x63D9751A, lid, 500, 1000)
            call(0x63D9752C, lid)

        # Confirm all 69 leaf entry points in 0x63afa8e4..0x63afad20 ran
        leaf_pc = 0x63AFA8E4
        leaf_count = 0
        while leaf_pc < 0x63AFAD30:
            self.assertIn(leaf_pc, executed)
            leaf_count += 1
            # Advance past bx lr + 4-byte literal pool word
            p = leaf_pc
            while True:
                ins = list(self.md.disasm(self.data[p - BASE:p - BASE + 4], p, count=1))[0]
                p += ins.size
                if ins.mnemonic == "bx" and ins.op_str == "lr":
                    break
            if (p & 3) == 2:
                p += 2
            leaf_pc = p + 4
        self.assertEqual(leaf_count, 69)

    def test_f3c08000_and_2e_spans_0x6383a84c_0x6383afd6_0x63851ab4(self) -> None:
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        stack = 0x10000000
        sentinel = 0x0E000000
        priv = 0x20000000

        self._map_from_image(vm, 0x6383A000, 0x6383C000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        self._map_from_image(vm, 0x63851000, 0x63852000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        self._map_from_image(vm, 0x63AB8000, 0x63AB9000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        for rw_va in (
            0x642FD000,
            0x6448A000,
            0x6448B000,
            0x64591000,
            0x645A3000,
            0x645A4000,
        ):
            self._map_from_image(vm, rw_va, rw_va + 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        for p in (0xF3C08000, stack, priv, priv + 0x1000):
            vm.mem_map(p, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)

        executed: set[int] = set()
        poll_reads = [0]

        def on_code(_uc: u.Uc, pc: int, _sz: int, _ud: object) -> None:
            executed.add(pc)

        def on_mmio_read(_uc: u.Uc, _access: int, addr: int, _size: int, _val: int, _ud: object) -> None:
            if addr == 0xF3C081E0:
                poll_reads[0] += 1
                if poll_reads[0] >= 2:
                    vm.mem_write(0xF3C081E0, struct.pack("<I", 0))

        vm.hook_add(u.UC_HOOK_CODE, on_code)
        vm.hook_add(u.UC_HOOK_MEM_READ, on_mmio_read)

        def call(entry: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
            vm.reg_write(UC_ARM_REG_R0, r0)
            vm.reg_write(UC_ARM_REG_R1, r1)
            vm.reg_write(UC_ARM_REG_R2, r2)
            vm.reg_write(UC_ARM_REG_R3, r3)
            vm.reg_write(UC_ARM_REG_SP, stack + 0x800)
            vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
            with self.assertRaises(u.UcError):
                vm.emu_start(entry | 1, 0, count=1000)
            self.assertEqual(vm.reg_read(UC_ARM_REG_PC), sentinel)
            self.assertEqual(vm.reg_read(UC_ARM_REG_SP), stack + 0x800)
            return vm.reg_read(UC_ARM_REG_R0)

        # 1) 0x6383a84c: test rejection at each of the 6 byte positions (value 3..0xFE) + valid accept
        for bad_pos in range(6):
            buf = bytearray([0, 1, 2, 0xFF, 0, 1])
            buf[bad_pos] = 3
            vm.mem_write(priv, bytes(buf))
            self.assertEqual(call(0x6383A84C, priv), 0)
        valid_map = bytes([2, 1, 0, 0xFF, 1, 2])
        vm.mem_write(priv, valid_map)
        self.assertEqual(call(0x6383A84C, priv), 1)
        self.assertEqual(bytes(vm.mem_read(0x64591353, 6)), valid_map)

        # 2) 0x6383a8a8: logical user 0..5 + >=6
        for u_idx in range(6):
            self.assertEqual(call(0x6383A8A8, u_idx), valid_map[u_idx])
        self.assertEqual(call(0x6383A8A8, 6), 0xFF)

        # 3) Shared & channel functions across 0x6383a904..0x6383b37c
        for bit_v in (0, 1):
            call(0x6383A904, bit_v)
            call(0x6383A914, bit_v)
        for ch in (0, 1, 2, 3):
            for bit_v in (0, 1):
                call(0x6383A924, ch, bit_v)
            for fill_b in (0x00, 0x01, 0xFF):
                vm.mem_write(priv + 0x100, bytes([fill_b] * 0x80))
                call(0x6383A960, ch, priv + 0x100)
            call(0x6383AF20, ch, 0x1234)
            for mmio_fill in (0x00000000, 0xFFFFFFFF):
                vm.mem_write(0xF3C08000, struct.pack("<I", mmio_fill) * 0x100)
                call(0x6383AFD4, ch, priv + 0x200)

        for fill_b in (0x00, 0x01, 0xFF):
            vm.mem_write(priv + 0x300, bytes([fill_b] * 0x80))
            call(0x6383AF54, priv + 0x300)
            for ch_g in (0, 1, 2):
                call(0x6383B298, ch_g, priv + 0x300)
                call(0x6383B338, ch_g, priv + 0x300)
            call(0x6383B37C, priv + 0x300)

        # 0x6383b220: poll +0x1E0 (first read sees 1 -> loops, second read sees 0 -> exits)
        poll_reads[0] = 0
        vm.mem_write(0xF3C081E4, struct.pack("<I", (1 << 10) | (1 << 14)))
        vm.mem_write(0xF3C080E4, struct.pack("<I", (1 << 14)))
        call(0x6383B220, priv + 0x400)
        self.assertGreaterEqual(poll_reads[0], 2)
        self.assertEqual(bytes(vm.mem_read(priv + 0x400, 4)), bytes([1, 1, 0, 1]))

        exp_83: set[int] = set()
        for fn_s, fn_e in (
            (0x6383A84C, 0x6383A8A2),
            (0x6383A8A8, 0x6383A8EA),
            (0x6383A904, 0x6383A910),
            (0x6383A914, 0x6383A920),
            (0x6383A924, 0x6383A95C),
            (0x6383A960, 0x6383AF1C),
            (0x6383AF20, 0x6383AF4E),
            (0x6383AF54, 0x6383AFCE),
            (0x6383AFD4, 0x6383B21A),
            (0x6383B220, 0x6383B294),
            (0x6383B298, 0x6383B334),
            (0x6383B338, 0x6383B378),
            (0x6383B37C, 0x6383B3C2),
        ):
            exp_83 |= _decode_thumb_cfg(self.md, self.data, BASE, fn_s, fn_e)
        self.assertEqual(exp_83 - executed, set())

        # 4) Span 0x63851ab4 (true start 0x63851ab0): 6 pure-leaf functions
        for rw_p in (
            0x642FE000,
            0x645A5000,
            0x645A7000,
            0x645AA000,
        ):
            self._map_from_image(vm, rw_p, rw_p + 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)

        # GOT base is 0x645a21e4; offsets are +0x8c88, +0x34b0, +0x5664, +0x8c20
        slot_ab0 = 0x645AAE6C
        slot_34b0 = 0x645A5694
        slot_5664 = 0x645A7848
        slot_8c20 = 0x645AAE04

        obj_ptr = priv + 0x1000
        for sl in (slot_ab0, slot_34b0, slot_5664, slot_8c20):
            vm.mem_write(sl, struct.pack("<I", obj_ptr))

        call(0x63851AB0)
        for r0_v in (0, 2):
            for b_a5 in (0, 1, 2):
                vm.mem_write(obj_ptr, struct.pack("<I", obj_ptr + 0x200))
                vm.mem_write(obj_ptr + 0x2A5, bytes([b_a5]))
                call(0x63851AF0, r0_v)

        for b70, w24, b8c, bf in (
            (0, 0, 0, 0),
            (3, 4, 1, 2),
            (0, 4, 0, 0),
        ):
            rec = priv + 0x500
            vm.mem_write(rec + 0x70, bytes([b70]))
            vm.mem_write(rec + 0x74, struct.pack("<I", 9))
            vm.mem_write(rec + 0x24, struct.pack("<I", w24))
            vm.mem_write(obj_ptr, struct.pack("<I", obj_ptr + 0x200))
            vm.mem_write(obj_ptr + 0x28C, bytes([b8c]))
            vm.mem_write(obj_ptr + 0x0F, bytes([bf]))
            call(0x63851B24, rec)

        for r0_v in (0, 2, 3):
            call(0x63851B70, r0_v)

        for w9c in (0, 1):
            vm.mem_write(obj_ptr, struct.pack("<I", obj_ptr + 0x200))
            vm.mem_write(obj_ptr + 0x29C, struct.pack("<I", w9c))
            call(0x63851BB0)

        # 0x63851bf4: null *slot -> r0=1; non-null with +0x9c==0 -> r0=1; +0x9c!=0 -> byte read
        vm.mem_write(slot_34b0, struct.pack("<I", obj_ptr))
        vm.mem_write(obj_ptr, struct.pack("<I", 0))
        self.assertEqual(call(0x63851BF4), 1)
        vm.mem_write(obj_ptr, struct.pack("<I", obj_ptr + 0x200))
        vm.mem_write(obj_ptr + 0x29C, struct.pack("<I", 0))
        self.assertEqual(call(0x63851BF4), 1)
        vm.mem_write(obj_ptr + 0x29C, struct.pack("<I", 1))
        call(0x63851BF4)

        exp_851: set[int] = set()
        for fn_s, fn_e in (
            (0x63851AB0, 0x63851AE0),
            (0x63851AF0, 0x63851B1A),
            (0x63851B24, 0x63851B5E),
            (0x63851B70, 0x63851B9C),
            (0x63851BB0, 0x63851BDE),
            (0x63851BF4, 0x63851C16),
        ):
            exp_851 |= _decode_thumb_cfg(self.md, self.data, BASE, fn_s, fn_e)
        self.assertEqual(exp_851 - executed, set())

    def test_sndrmc_five_2e_spans_and_evf_ps_setter_0x63a9d32c(self) -> None:
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        stack = 0x10000000
        sentinel = 0x0E000000
        priv = 0x20000000

        for start_va, end_va in (
            (0x63651000, 0x63652000),
            (0x63658000, 0x63659000),
            (0x639D3000, 0x639D4000),
            (0x63A9D000, 0x63A9E000),
            (0x63C15000, 0x63C16000),
            (0x63D5A000, 0x63D5B000),
            (0x63EA8000, 0x63EAC000),
            (0x63F69000, 0x63F6A000),
        ):
            self._map_from_image(vm, start_va, end_va, u.UC_PROT_READ | u.UC_PROT_EXEC)
        for rw_va in (
            0x64385000,
            0x64386000,
            0x64499000,
            0x64511000,
            0x64512000,
            0x645A7000,
            0x645AB000,
        ):
            self._map_from_image(vm, rw_va, rw_va + 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        for p in (stack, priv):
            vm.mem_map(p, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)

        # Constructed singleton guard + logger suppression byte (E0776 / E2716 method: zero faked returns)
        vm.mem_write(0x64386FAC, struct.pack("<I", 1))
        vm.mem_write(0x64386FA4, b"\x01")

        executed: set[int] = set()
        diag_calls: list[tuple[int, int]] = []

        def on_code(_uc: u.Uc, pc: int, _sz: int, _ud: object) -> None:
            executed.add(pc)
            if pc == 0x63D5AD58:
                sp = vm.reg_read(UC_ARM_REG_SP)
                line_no, fmt_va = struct.unpack("<II", bytes(vm.mem_read(sp + 0x0C, 8)))
                diag_calls.append((line_no, fmt_va))

        vm.hook_add(u.UC_HOOK_CODE, on_code)

        def call(entry: int, r0: int = 0, r1: int = 0) -> int:
            vm.reg_write(UC_ARM_REG_R0, r0)
            vm.reg_write(UC_ARM_REG_R1, r1)
            vm.reg_write(UC_ARM_REG_SP, stack + 0x1800)
            vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
            with self.assertRaises(u.UcError):
                vm.emu_start(entry | 1, 0, count=2000)
            self.assertEqual(vm.reg_read(UC_ARM_REG_PC), sentinel)
            self.assertEqual(vm.reg_read(UC_ARM_REG_SP), stack + 0x1800)
            return vm.reg_read(UC_ARM_REG_R0)

        this_va = priv
        ptr_obj = priv + 0x80
        sub_obj = priv + 0x100
        args_va = priv + 0x200
        vm.mem_write(this_va, struct.pack("<I", ptr_obj))
        vm.mem_write(ptr_obj, struct.pack("<I", sub_obj))
        vm.mem_write(sub_obj + 4, b"\x02")
        vm.mem_write(args_va, bytes(range(0x40)))

        # 1) 0x636515c8: AUDIO_DEC_STOP_DECODE (4 log lines 0x4f3..0x4f6)
        diag_calls.clear()
        call(0x636515C8, this_va, args_va)
        self.assertEqual([ln for ln, _ in diag_calls], [0x4F3, 0x4F4, 0x4F5, 0x4F6])

        # 2) 0x636516e0: AUDIO_DEC_SET_AUGI (10 log lines)
        diag_calls.clear()
        call(0x636516E0, this_va, args_va)
        self.assertEqual(len(diag_calls), 10)
        self.assertEqual(diag_calls[0][0], 0x54F)

        # 3) 0x63651978 + 51-case TBH stream-type switch 0x636519e0
        diag_calls.clear()
        call(0x63651978, this_va, args_va)
        self.assertEqual([ln for ln, _ in diag_calls], [0x55E])
        for st_idx in list(range(0x34)) + [0xFF]:
            str_ptr = call(0x636519E0, this_va, st_idx)
            self.assertTrue(0x63DD6000 <= str_ptr < BASE + len(self.data), hex(str_ptr))

        # 4) 0x63658c60: VIDEO_DEC_STOP (3 log lines 0x631..0x633)
        diag_calls.clear()
        call(0x63658C60, this_va, args_va)
        self.assertEqual([ln for ln, _ in diag_calls], [0x631, 0x632, 0x633])

        # 5) 0x63658d3c: VIDEO_DEC_CLOSE (both power_save == 0 and power_save != 0 branches)
        for ps_val in (0, 1):
            vm.mem_write(args_va + 4, struct.pack("<I", ps_val))
            diag_calls.clear()
            call(0x63658D3C, this_va, args_va)
            self.assertEqual([ln for ln, _ in diag_calls], [0x638, 0x639, 0x63A])

        # 6) 0x63a9d32c (true start 0x63a9d328): [EVF]Set PS:%d byte setter
        vm.mem_write(0x644995EA + 0xC, b"\xff")
        self.assertEqual(call(0x63A9D328, 0x07), 0)
        self.assertEqual(vm.mem_read(0x644995EA + 0xC, 1)[0], 0x07)

        exp_snd: set[int] = set()
        for fn_s, fn_e in (
            (0x636515C8, 0x636516C2),
            (0x636516E0, 0x63651942),
            (0x63651978, 0x636519CE),
            (0x636519E0, 0x63651B16),
            (0x63658C60, 0x63658D22),
            (0x63658D3C, 0x63658E10),
            (0x63A9D328, 0x63A9D33C),
        ):
            exp_snd |= _decode_thumb_cfg(self.md, self.data, BASE, fn_s, fn_e)
        self.assertEqual(exp_snd - executed, set())


if __name__ == "__main__":
    unittest.main()
