"""Bounded Unicorn original-code contract replays for S2E AudioIp 0xF3420000..0xF3423000, 0xF3405000, 0xF3408000 and 0x63856aa0 (E6002).

Offline CI executes deterministic Thumb-2 synthetic fixtures verifying the
sub.w-offset posted-write accessor (0xF3405000/0xF3408000) and the channel-indexed
AudioIp register calculator ((ch + 0x3cd084) << 10) without requiring proprietary
firmware bytes. When the locally unpacked ILCE-6400 v2.00 ``av-cam.bin`` image is
present, the full original-code Unicorn replay suite runs with zero synthesized
callee returns.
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
        UC_ARM_REG_C1_C0_2,
        UC_ARM_REG_FPEXC,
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


@unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
class SyntheticS2EAudioIpFixtureTests(unittest.TestCase):
    """Offline CI synthetic Thumb-2 tests (no firmware required)."""

    def test_synthetic_subw_posted_write_and_channel_shift_fixture(self) -> None:
        # 1) sub.w r0, r0, #0xcc00000; str r1, [r0]; ldr r0, [r0]; bx lr
        #    f1a0 604c  sub.w r0, r0, #0xcc00000
        #    6001       str r1, [r0]
        #    6800       ldr r0, [r0]
        #    4770       bx lr
        code_base = 0x08000000
        stack = 0x10000000
        sentinel = 0x0E000000
        fixture = bytes.fromhex("a0f14c60016000687047")
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        vm.mem_map(code_base, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(code_base, fixture)
        for p in (0xF3405000, 0xF3408000, stack):
            vm.mem_map(p, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)

        for off, val, exp_addr in (
            (0x5000, 0x00000003, 0xF3405000),
            (0x8000, 0xFFFFFFFF, 0xF3408000),
        ):
            vm.reg_write(UC_ARM_REG_R0, off)
            vm.reg_write(UC_ARM_REG_R1, val)
            vm.reg_write(UC_ARM_REG_SP, stack + 0x800)
            vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
            with self.assertRaises(u.UcError):
                vm.emu_start(code_base | 1, 0, count=20)
            self.assertEqual(vm.reg_read(UC_ARM_REG_PC), sentinel)
            self.assertEqual(vm.reg_read(UC_ARM_REG_R0), val)
            self.assertEqual(
                struct.unpack("<I", bytes(vm.mem_read(exp_addr, 4)))[0],
                val,
            )


@unittest.skipUnless(
    HAVE_UNICORN and HAVE_CAPSTONE and _find_avcam_bin() is not None,
    "local ILCE-6400 v2.00 av-cam.bin or unicorn/capstone is not available",
)
class RealImageS2EAudioIpReplayTests(unittest.TestCase):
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
            try:
                vm.mem_map(page, 0x1000, prot)
            except u.UcError:
                continue
            if BASE <= page < BASE + len(self.data):
                chunk = self.data[page - BASE:page - BASE + 0x1000]
                vm.mem_write(page, chunk.ljust(0x1000, b"\x00"))

    def test_f3405000_and_f3408000_posted_write_and_read_wrappers(self) -> None:
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        stack = 0x10000000
        sentinel = 0x0E000000
        stop_pc = 0x0F000000

        self._map_from_image(vm, 0x639F0000, 0x639F2000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        self._map_from_image(vm, 0x63D66000, 0x63D68000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        self._map_from_image(vm, 0x6438D000, 0x6438E000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        self._map_from_image(vm, 0x645AC000, 0x645AD000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        for p in (0xF3405000, 0xF3408000, stack):
            vm.mem_map(p, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)

        fmt_stops: list[tuple[int, int]] = []

        def on_code(_uc: u.Uc, pc: int, _sz: int, _ud: object) -> None:
            if pc == 0x639F052C:
                fmt_stops.append((vm.reg_read(UC_ARM_REG_R0), vm.reg_read(UC_ARM_REG_R1)))
                vm.reg_write(UC_ARM_REG_PC, stop_pc | 1)

        vm.hook_add(u.UC_HOOK_CODE, on_code)

        def call(entry: int, r0: int = 0) -> int:
            vm.reg_write(UC_ARM_REG_R0, r0)
            vm.reg_write(UC_ARM_REG_SP, stack + 0x800)
            vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
            with self.assertRaises(u.UcError):
                vm.emu_start(entry | 1, 0, count=200)
            return vm.reg_read(UC_ARM_REG_R0)

        # 0xF3405000 writer 0x63d67018 -> 0x63d66a44 -> 0x639f04c4 (posted readback to *0x645ac92c = 0x6438d644)
        for v in (1, 3, 0xA5A55A5A):
            call(0x63D67018, v)
            self.assertEqual(vm.reg_read(UC_ARM_REG_PC), sentinel)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF3405000, 4)))[0], v)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0x6438D644, 4)))[0], v)

        # pbl_fcs_trigger_mode debug handler 0x639f126c writes 3 to 0xF3405000 then calls formatter(0xF3405000, 1)
        fmt_stops.clear()
        vm.mem_write(0xF3405000, struct.pack("<I", 0))
        call(0x639F126C)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF3405000, 4)))[0], 3)
        self.assertEqual(fmt_stops, [(0xF3405000, 1)])

        # 0xF3408000 writer 0x63d6702a, reader 0x63d67022, pbl_intbndl_get 0x63d66aea, pbl_intbndl_set 0x639f1250
        call(0x63D6702A, 0x12345678)
        self.assertEqual(vm.reg_read(UC_ARM_REG_PC), sentinel)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF3408000, 4)))[0], 0x12345678)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0x6438D644, 4)))[0], 0x12345678)
        self.assertEqual(call(0x63D67022), 0x12345678)
        self.assertEqual(call(0x63D66AEA), 0)

        fmt_stops.clear()
        call(0x639F1250)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF3408000, 4)))[0], 0xFFFFFFFF)
        self.assertEqual(fmt_stops, [(0xF3408000, 1)])

    def test_audioip_four_pages_six_2e_spans_and_boot_init_replay(self) -> None:
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        vm.reg_write(UC_ARM_REG_C1_C0_2, vm.reg_read(UC_ARM_REG_C1_C0_2) | (0xF << 20))
        vm.reg_write(UC_ARM_REG_FPEXC, 0x40000000)

        stack = 0x10000000
        sentinel = 0x0E000000
        priv = 0x20000000

        for s_va, e_va in (
            (0x635D9000, 0x635DA000),
            (0x639E4000, 0x639EB000),
            (0x63AB8000, 0x63AB9000),
            (0x63C15000, 0x63C16000),
            (0x63D62000, 0x63D64000),
            (0x63E2B000, 0x63E2F000),
            (0x63E68000, 0x63E69000),
            (0x63F55000, 0x63F57000),
        ):
            self._map_from_image(vm, s_va, e_va, u.UC_PROT_READ | u.UC_PROT_EXEC)
        for rw_s, rw_e in (
            (0x64389000, 0x6438A000),
            (0x64495000, 0x64496000),
            (0x64554000, 0x64555000),
            (0x645A1000, 0x645AC000),
        ):
            self._map_from_image(vm, rw_s, rw_e, u.UC_PROT_READ | u.UC_PROT_WRITE)
        for mmio_p in (0xF3420000, 0xF3421000, 0xF3422000, 0xF3423000):
            vm.mem_map(mmio_p, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(stack, 0x4000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(priv, 0x4000, u.UC_PROT_READ | u.UC_PROT_WRITE)

        executed: set[int] = set()
        stop_pc = 0x0F000000
        init_stops: list[tuple[int, int]] = []

        def on_code(_uc: u.Uc, pc: int, _sz: int, _ud: object) -> None:
            if pc == 0x639E900C:
                init_stops.append((vm.reg_read(UC_ARM_REG_R0), vm.reg_read(UC_ARM_REG_R1)))
                vm.reg_write(UC_ARM_REG_PC, stop_pc | 1)
                return
            executed.add(pc)

        vm.hook_add(u.UC_HOOK_CODE, on_code)

        def call(entry: int, r0: int = 0, r1: int = 0, r2: int = 0, expect_pc: int = sentinel) -> int:
            vm.reg_write(UC_ARM_REG_R0, r0)
            vm.reg_write(UC_ARM_REG_R1, r1)
            vm.reg_write(UC_ARM_REG_R2, r2)
            vm.reg_write(UC_ARM_REG_SP, stack + 0x3800)
            vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
            with self.assertRaises(u.UcError):
                vm.emu_start(entry | 1, 0, count=20000)
            self.assertEqual(vm.reg_read(UC_ARM_REG_PC), expect_pc)
            if expect_pc == sentinel:
                self.assertEqual(vm.reg_read(UC_ARM_REG_SP), stack + 0x3800)
            return vm.reg_read(UC_ARM_REG_R0)

        # Populate a 0x400-byte adj calibration block at priv + 0x1000 and bind *0x64389320 via 0x639e4c58
        adj_va = priv + 0x1000
        vm.mem_write(adj_va, bytes((idx & 0xFF) for idx in range(0x400)))
        call(0x639E4C58, adj_va)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0x64389320, 4)))[0], adj_va)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF342233C, 4)))[0], 0x80)

        # 1) S9R boot init sequence 0x639e8b78(boot_rec) up to message boundary 0x639e900c -> verifies E0529 boot writes!
        boot_rec = priv + 0x2000
        coef_tbl = priv + 0x2400
        vm.mem_write(coef_tbl, bytes(range(0x40)))
        for off_w in range(0, 0x300, 4):
            vm.mem_write(boot_rec + off_w, struct.pack("<I", coef_tbl))
        call(0x639E8B78, boot_rec, expect_pc=stop_pc)
        self.assertEqual(len(init_stops), 1)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF3420C00, 4)))[0], 1)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF3420C50, 4)))[0], 6)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF3422444, 4)))[0], 0xF30C000C)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF3423008, 4)))[0], 1)

        # 2) Span 0x639e442a (true start 0x639e4428): all 42 functions
        samples_va = priv + 0x300
        gains_va = priv + 0x380
        vm.mem_write(samples_va, struct.pack("<8i", 1000, -1000, 0x3FFFFFFF, -0x3FFFFFFF, 5, -5, 0, 42) * 3)
        vm.mem_write(gains_va, struct.pack("<3i", 0x1000, 0x2000, 0x0800))
        for shift_n in (2, 9):
            call(0x639E44BC, shift_n)
        call(0x639E4428, samples_va, gains_va)
        for ch_k in (0, 1, 2):
            call(0x639E44D0, ch_k)
        for setter_va in (
            0x639E44E0, 0x639E44EC, 0x639E44F8, 0x639E4504, 0x639E4510,
            0x639E451C, 0x639E4528, 0x639E4534, 0x639E4540,
        ):
            call(setter_va, 1)
        call(0x639E454C, coef_tbl)
        for fn0 in (0x639E45EC, 0x639E45F8, 0x639E4604, 0x639E4610, 0x639E461C, 0x639E463C, 0x639E464C, 0x639E465C):
            call(fn0)
        for b_v in (0, 1):
            call(0x639E462C, b_v)
        for ch_i in (0, 1, 2, 3):
            call(0x639E466C, ch_i, 0x10, 0x11110000 | ch_i)
            self.assertEqual(call(0x639E467C, ch_i, 0x10), 0x11110000 | ch_i)
        vm.mem_write(priv + 0x400, bytes([1, 2, 1, 0, 1]))
        call(0x639E468C, priv + 0x400)
        for rmw_va in (
            0x639E46B8, 0x639E46C8, 0x639E46D8, 0x639E46E8, 0x639E46F8,
            0x639E4708, 0x639E4718, 0x639E4728, 0x639E4738,
        ):
            call(rmw_va, 1)
            call(rmw_va, 0)
        call(0x639E4748, 0x11)
        call(0x639E4754, 0x22)
        call(0x639E4760, 0x33, 0x44, 0x55)
        call(0x639E4774)
        call(0x639E4780)
        for v_78c in (0, 1, 2, 8):
            vm.mem_write(0xF3422374, struct.pack("<I", v_78c))
            call(0x639E478C, 0xF3422374)
        call(0x639E47FC)
        vm.mem_write(priv + 0x420, struct.pack("<5i", 10, 20, 100, -100, 2))
        call(0x639E4820, priv + 0x420)

        # 3) Spans 0x639e4e44, 0x639e4d7e (0x639e4d78), 0x639e488e (0x639e4888), 0x639e54ce (0x639e54cc)
        cfg_in = priv + 0x500
        for f_flag in (0, 1):
            vm.mem_write(0x64389324, struct.pack("<I", f_flag))
            for w_pat in (
                (0x08080808, 0x30001231, 0x01020304, 0x05060708, 0x090A0B0C, 0x0D0E0F10, 0x11121314, 0x12340120, 0x12111111),
                (0x01010101, 0x00000000, 0, 0, 0, 0, 0, 0x00000000, 0x00000000),
            ):
                vm.mem_write(cfg_in, struct.pack("<9I", *w_pat))
                call(0x639E4E44, cfg_in)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF3422000, 4)))[0], 0)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF3422004, 4)))[0], 0x83)

        for d78_mode in (0, 1, 2):
            vm.mem_write(priv + 0x580, struct.pack("<I", d78_mode))
            call(0x639E4D78, priv + 0x580)

        for f_flag in (0, 1):
            vm.mem_write(0x64389324, struct.pack("<I", f_flag))
            vm.mem_write(priv + 0x590, struct.pack("<4I", 0x1230, 0x34, 0x56, 0x78))
            call(0x639E5484, priv + 0x590)
            call(0x639E54AC, priv + 0x590)
            call(0x639E54B8, priv + 0x590)
            for adj51 in (0, 3):
                vm.mem_write(adj_va + 0x51, bytes([adj51]))
                call(0x639E54CC, priv + 0x590)
            call(0x639E552C, priv + 0x590)
            call(0x639E554C, priv + 0x590)
            call(0x639E5558, 1)
            for arg_564 in (0, 2):
                call(0x639E5564, arg_564)
            vm.mem_write(priv + 0x5B0, struct.pack("<I", priv + 0x590))
            call(0x639E55A8, priv + 0x5B0)
            for c0_bit in (0, 1):
                call(0x639E55C0, c0_bit)
            call(0x639E5634, 1)
            call(0x639E5644, 1)
            call(0x639E5654)

        # 4) All 26 MMIO/state functions in 0x639e5980..0x639e5d64 (span 0x639e5982)
        call(0x639E5564, 2)  # sets 0x644951fa = 2
        for b_rise in (0, 1):
            vm.mem_write(0x644951F2, bytes([b_rise]))
            call(0x639E5980, 0)
        vm.mem_write(0x64389324, struct.pack("<I", 0))
        for k_idx in (0, 0xFF, 0x40):
            call(0x639E5B20, k_idx)
        call(0x639E5BAC, priv + 0x600)
        call(0x639E5BC8, priv + 0x620)
        call(0x639E5BD8, priv + 0x624)
        call(0x639E5BE8, 7)
        for fn_5c in (
            0x639E5C1C, 0x639E5C28, 0x639E5C38, 0x639E5C48, 0x639E5C58,
            0x639E5C68, 0x639E5C78, 0x639E5C88, 0x639E5C94, 0x639E5CA0,
            0x639E5CAC, 0x639E5CB8, 0x639E5CC4, 0x639E5CD0, 0x639E5CDC,
            0x639E5CE8, 0x639E5CF4, 0x639E5D00, 0x639E5D0C, 0x639E5D18,
        ):
            call(fn_5c, 3)

        # 5) Span 0x639e9e64: [AIP][SYSND] UPDATE_SP + all 46 register setters/getters
        cmd_va = priv + 0x700
        arg_va = priv + 0x740
        vm.mem_write(arg_va, struct.pack("<I", 0x12345600))
        # Valid (start=1, preStart=2, stop=0) -> calls 0x63d639cc(*arg) and returns 0
        vm.mem_write(cmd_va + 0x10, struct.pack("<III", 2, 1, 0))
        self.assertEqual(call(0x639E9E64, cmd_va, arg_va), 0)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF3421C18, 4)))[0], 0x12345600)
        # Invalid -> returns 0x1004
        for pre_s, st_s, sp_s in ((0, 1, 0), (2, 0, 0), (2, 1, 1)):
            vm.mem_write(cmd_va + 0x10, struct.pack("<III", pre_s, st_s, sp_s))
            self.assertEqual(call(0x639E9E64, cmd_va, arg_va), 0x1004)

        all_9e64_setters = (
            0x639E9EA4, 0x639E9EC0, 0x639E9EDC, 0x639E9EF8, 0x639E9F14, 0x639E9F30,
            0x639E9F4C, 0x639E9F68, 0x639E9F84, 0x639E9FA0, 0x639E9FD0, 0x639E9FEC,
            0x639EA014, 0x639EA02C, 0x639EA048, 0x639EA064, 0x639EA080, 0x639EA09C,
            0x639EA0B8, 0x639EA0D4, 0x639EA0F0, 0x639EA10C, 0x639EA128, 0x639EA144,
            0x639EA160, 0x639EA17C, 0x639EA198, 0x639EA1B4, 0x639EA1D0, 0x639EA1EC,
            0x639EA204, 0x639EA21C, 0x639EA234, 0x639EA24C, 0x639EA274, 0x639EA29C,
            0x639EA2BC, 0x639EA2D8, 0x639EA390, 0x639EA3AC, 0x639EA3C8, 0x639EA3E4,
            0x639EA3F8, 0x639EA410,
        )
        for fn_9e in all_9e64_setters:
            call(fn_9e, 1)
        call(0x639EA428, priv + 0x800)
        call(0x639EA300, priv + 0x800)

        # Verify every single sub-function entry in the 6 promoted AudioIp 2E spans executed!
        for entry_check in (
            0x639E4428, 0x639E4888, 0x639E4C28, 0x639E4C58, 0x639E4D78,
            0x639E4E44, 0x639E5484, 0x639E54CC, 0x639E9E64, 0x639EA300, 0x639EA428,
        ) + all_9e64_setters:
            self.assertIn(entry_check, executed, hex(entry_check))

    def test_2e_span_0x63856aa0_full_original_replay(self) -> None:
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        stack = 0x10000000
        sentinel = 0x0E000000
        stop_pc = 0x0F000000
        priv = 0x20000000

        self._map_from_image(vm, 0x63856000, 0x63857000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        self._map_from_image(vm, 0x6393F000, 0x63940000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        self._map_from_image(vm, 0x63EFF000, 0x63F01000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        for rw_p in (
            0x642FE000,
            0x64415000,
            0x6448B000,
            0x645A2000,
            0x645A4000,
            0x645A9000,
        ):
            self._map_from_image(vm, rw_p, rw_p + 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        for p in (stack, priv):
            vm.mem_map(p, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)

        executed: set[int] = set()
        tail_stops: list[tuple[int, int]] = []

        def on_code(_uc: u.Uc, pc: int, _sz: int, _ud: object) -> None:
            if pc == 0x6393FF0C:
                tail_stops.append((vm.reg_read(UC_ARM_REG_R0), vm.reg_read(UC_ARM_REG_R1)))
                vm.reg_write(UC_ARM_REG_PC, stop_pc | 1)
                return
            executed.add(pc)

        vm.hook_add(u.UC_HOOK_CODE, on_code)

        def call(entry: int) -> int:
            vm.reg_write(UC_ARM_REG_SP, stack + 0x800)
            vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
            with self.assertRaises(u.UcError):
                vm.emu_start(entry | 1, 0, count=200)
            return vm.reg_read(UC_ARM_REG_R0)

        # GOT slots: *0x645a2fc8 -> 0x642fe7dc (state word), *0x645a9088 -> ptr to lens rec, *0x645a42e0 -> flag rec
        lens_rec = priv + 0x100
        flag_rec = priv + 0x200
        vm.mem_write(0x645A42E0, struct.pack("<I", flag_rec))
        vm.mem_write(0x642FE7B8, struct.pack("<I", lens_rec))

        # 1) 0x63856aa0 across state in (0, 1, 5) and u16[+0x24] in (0x107, 0x108)
        for st_val, hw_val, want in (
            (0, 0x108, 0),
            (1, 0x107, 0),
            (1, 0x108, 1),
            (5, 0x200, 1),
        ):
            vm.mem_write(0x642FE7DC, struct.pack("<I", st_val))
            vm.mem_write(lens_rec + 0x24, struct.pack("<H", hw_val))
            self.assertEqual(call(0x63856AA0), want)
            self.assertEqual(vm.reg_read(UC_ARM_REG_PC), sentinel)

        # 2) Leaves 0x63856ae0, 0x63856aec, 0x63856b18
        vm.mem_write(lens_rec + 0x2B, bytes([0x36, 0x80]))
        call(0x63856AEC)
        self.assertEqual(vm.reg_read(UC_ARM_REG_PC), sentinel)
        self.assertEqual(call(0x63856AE0), 0x8036)
        self.assertEqual(vm.reg_read(UC_ARM_REG_PC), sentinel)
        call(0x63856B18)
        self.assertEqual(vm.reg_read(UC_ARM_REG_PC), sentinel)

        # 3) 0x63856b24: null pointer -> tail-branch to 0x6393ff0c(fmt, 0x1c6); non-null 0x8036/0x8037/0x8038/0x8039
        vm.mem_write(0x642FE7B8, struct.pack("<I", 0))
        tail_stops.clear()
        call(0x63856B24)
        self.assertEqual(len(tail_stops), 1)
        self.assertEqual(tail_stops[0][1], 0x1C6)

        vm.mem_write(0x642FE7B8, struct.pack("<I", lens_rec))
        for lid, flag_b in (
            (0x8036, 0x00), (0x8036, 0x01),
            (0x8037, 0x00), (0x8037, 0x02),
            (0x8038, 0x00), (0x8038, 0x04),
            (0x8039, 0xFF),
        ):
            vm.mem_write(lens_rec + 0x2B, struct.pack("<H", lid))
            vm.mem_write(flag_rec + 0x21, bytes([flag_b]))
            call(0x63856B24)
            self.assertEqual(vm.reg_read(UC_ARM_REG_PC), sentinel)

        for entry_va in (0x63856AA0, 0x63856AE0, 0x63856AEC, 0x63856B18, 0x63856B24):
            self.assertIn(entry_va, executed)


if __name__ == "__main__":
    unittest.main()
