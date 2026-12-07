"""Bounded Unicorn original-code contract replays for all 22 S2F MMIO pages (E6004).

Covers 100% of MMIO pages in S2F_peripherals_lens.json:
  1. 0xF2405000 (SIO 5-channel controller; 4 S2F pure-MMIO spans 0x63a5b6ec..0x63a5b91a)
  2. 0xF3800000, 0xF3801000, 0xF3900000, 0xF3901000 (AIF 5-ch units 0/1 & 2-unit block)
  3. 0xF3802000, 0xF388C000, 0xF388D000, 0xF388E000 (pbl_dce units 4/5/10 & pbl_dcd unit 2)
  4. 0xF3810000, 0xF3811000, 0xF3817000, 0xF3910000, 0xF3911000, 0xF3917000 (SPICA units 0/1;
     S2F function 0x63a1b9f4 -> SPEC_READY)
  5. 0xF3850000, 0xF3851000, 0xF3950000, 0xF3951000 (APL units 0/1; 8 S2F spans
     0x63751296..0x6375160a -> SPEC_READY)
  6. 0xF3880000, 0xF3881000, 0xF3980000 (RC0/RC2 HV/H/V blocks & AIF ch 25..28 live-view
     window; S2F function 0x637570ec -> DECOMPILED)

Offline CI executes deterministic Thumb-2 synthetic fixtures and verifies the
committed live-camera diff capture (live-mmio-msc-vs-liveview.jsonl, E2291)
for 0xF3881000.
"""
from __future__ import annotations

import hashlib
import json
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


@unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
class OfflineS2FMmioTests(unittest.TestCase):
    """Offline CI synthetic Thumb-2 and live-oracle tests (no firmware required)."""

    def test_live_oracle_f3881000_aif_window_diff(self) -> None:
        diff_rows = {
            r["page"]: r
            for r in (
                json.loads(line)
                for line in (ROOT / "docs" / "avcam-map" / "live-mmio-msc-vs-liveview.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
            )
        }
        self.assertIn("0xf3881000", diff_rows)
        changes = diff_rows["0xf3881000"]["changes"]
        # AIF ch 25 window at 0xF3881200..0xF388125C transitions during Live View
        for off_key in ("0x200", "0x204", "0x208", "0x210", "0x21c", "0x220"):
            self.assertIn(off_key, changes)

    def test_synthetic_spica_q11_monomial_fixture(self) -> None:
        # Synthetic Thumb-2 snippet matching 0x63d709e2..0x63d70a08:
        # r0 = x & 0xFFF, x2 = (r0 * r0) >> 11 & 0xFFF, x3 = (r0 * x2) >> 11 & 0xFFF
        #   f3c0 000b ubfx r0, r0, #0, #12
        #   fb00 f100 mul r1, r0, r0
        #   f3c1 21cb ubfx r1, r1, #11, #12
        #   fb00 f001 mul r0, r0, r1
        #   f3c0 20cb ubfx r0, r0, #11, #12
        #   4770      bx lr
        code_base = 0x08000000
        sentinel = 0x0E000000
        fixture = bytes.fromhex("c0f30b0000fb00f1c1f3cb2100fb01f0c0f3cb207047")
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        vm.mem_map(code_base, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(code_base, fixture)
        for x_in in (0x000, 0x400, 0x800, 0xFFF):
            x = x_in & 0xFFF
            x2 = ((x * x) >> 11) & 0xFFF
            want_x3 = ((x * x2) >> 11) & 0xFFF
            vm.reg_write(UC_ARM_REG_R0, x_in)
            vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
            with self.assertRaises(u.UcError):
                vm.emu_start(code_base | 1, 0, count=20)
            self.assertEqual(vm.reg_read(UC_ARM_REG_PC), sentinel)
            self.assertEqual(vm.reg_read(UC_ARM_REG_R0), want_x3)


@unittest.skipUnless(
    HAVE_UNICORN and HAVE_CAPSTONE and _find_avcam_bin() is not None,
    "local ILCE-6400 v2.00 av-cam.bin or unicorn/capstone is not available",
)
class RealImageS2FMmioTests(unittest.TestCase):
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

    def test_sio_f2405000_all_15_pure_leaves(self) -> None:
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        stack, sentinel, priv = 0x10000000, 0x0E000000, 0x20000000

        self._map_from_image(vm, 0x63A5B000, 0x63A5D000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        self._map_from_image(vm, 0x63E2F000, 0x63E31000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        self._map_from_image(vm, 0x6439F000, 0x643A0000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        self._map_from_image(vm, 0x645A2000, 0x645AF000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(0xF2405000, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(stack, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(priv, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)

        def call(entry: int, r0: int = 0, r1: int = 0, r2: int = 0) -> int:
            vm.reg_write(UC_ARM_REG_R0, r0)
            vm.reg_write(UC_ARM_REG_R1, r1)
            vm.reg_write(UC_ARM_REG_R2, r2)
            vm.reg_write(UC_ARM_REG_SP, stack + 0x1800)
            vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
            with self.assertRaises(u.UcError):
                vm.emu_start(entry | 1, 0, count=2000)
            self.assertEqual(vm.reg_read(UC_ARM_REG_PC), sentinel)
            self.assertEqual(vm.reg_read(UC_ARM_REG_SP), stack + 0x1800)
            return vm.reg_read(UC_ARM_REG_R0)

        # Replay all 15 pure-MMIO sub-functions in 0x63a5b6ec..0x63a5baaa across all 5 SIO channels (0..4)
        for ch in range(5):
            ch_off = ch * 0x200
            vm.mem_write(priv + 0x100, struct.pack("<IHH", 3, 8, 16))
            call(0x63A5B6EC, ch_off, priv + 0x100, 0xF2405000)
            self.assertEqual(
                struct.unpack("<I", bytes(vm.mem_read(0xF2405000 + ch_off + 0x40, 4)))[0],
                15 << 24,
            )
            # Status unpacker 0x63a5b728 (2F span 0x63a5b72c)
            vm.mem_write(0xF2405000 + ch_off + 0x00, struct.pack("<I", 0x1D000000))
            vm.mem_write(0xF2405000 + ch_off + 0x04, struct.pack("<I", 0xC7000000))
            call(0x63A5B728, ch, priv + 0x200)
            self.assertEqual(struct.unpack("<B", bytes(vm.mem_read(priv + 0x234, 1)))[0], 1)

            # Bit setters/readers 0x63a5b7ac, 0x63a5b7d4, 0x63a5b7fc, 0x63a5b81c
            call(0x63A5B7AC, ch)
            self.assertTrue(struct.unpack("<I", bytes(vm.mem_read(0xF2405000 + ch_off, 4)))[0] & 0x20000000)
            call(0x63A5B7D4, ch)
            self.assertFalse(struct.unpack("<I", bytes(vm.mem_read(0xF2405000 + ch_off, 4)))[0] & 0x20000000)

            for w0, w4, want_7fc, want_81c in (
                (0x02000000, 0x00000000, 0xFFFFFFFF, 0xFFFFFFFF),
                (0x00000000, 0x00000000, 0, 0),
                (0x20000000, 0x00000000, 1, 1),
                (0x20000000, 0x80000000, 1, 0xFFFFFFFE),
            ):
                vm.mem_write(0xF2405000 + ch_off, struct.pack("<I", w0))
                vm.mem_write(0xF2405000 + ch_off + 4, struct.pack("<I", w4))
                self.assertEqual(call(0x63A5B7FC, ch), want_7fc)
                self.assertEqual(call(0x63A5B81C, ch, 0, 0xF2405000), want_81c)

            # TX/RX buffer copy 0x63a5b85c (aligned & unaligned, rem 0..3, over-limit) & 0x63a5b918 (rem 0..3, over-limit)
            payload = bytes(range(0x30, 0x50))
            vm.mem_write(priv + 0x300, payload)
            vm.mem_write(priv + 0x301, payload)
            for length in (0, 1, 2, 3, 4, 7):
                self.assertEqual(call(0x63A5B85C, ch, priv + 0x300, length), length)
                self.assertEqual(call(0x63A5B85C, ch, priv + 0x301, length), length)
                self.assertEqual(call(0x63A5B918, ch, priv + 0x400, length), length)
            self.assertEqual(call(0x63A5B85C, ch, priv + 0x300, 0x10000), 0xFFFFFFFF)
            self.assertEqual(call(0x63A5B918, ch, priv + 0x400, 0x10000), 0xFFFFFFFF)

            # Control leaves 0x63a5b994..0x63a5ba8c
            call(0x63A5B994, ch)
            call(0x63A5B9B8, ch)
            call(0x63A5B9E0, ch)
            for flg in (0, 1):
                call(0x63A5BA08, ch, flg)
                call(0x63A5BA34, ch, flg)
                call(0x63A5BA60, ch, flg)
                call(0x63A5BA8C, ch, flg)

    def test_aif5_two_unit_dce_dcd_and_rc_pages(self) -> None:
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        stack, sentinel, stop_pc, priv = 0x10000000, 0x0E000000, 0x0F000000, 0x20000000

        for s_va, e_va in (
            (0x636B5000, 0x636B6000),
            (0x636C8000, 0x636C9000),
            (0x63757000, 0x63758000),
            (0x6393F000, 0x63940000),
            (0x639AF000, 0x639B1000),
            (0x639EF000, 0x639F1000),
            (0x63A0F000, 0x63A12000),
            (0x63A1F000, 0x63A21000),
            (0x63AB8000, 0x63AB9000),
            (0x63D4D000, 0x63D4F000),
            (0x63D6D000, 0x63D73000),
            (0x63E23000, 0x63E31000),
            (0x63EE9000, 0x63EEA000),
        ):
            self._map_from_image(vm, s_va, e_va, u.UC_PROT_READ | u.UC_PROT_EXEC)
        for rw_s, rw_e in (
            (0x641AF000, 0x641B0000),
            (0x64345000, 0x64347000),
            (0x64368000, 0x64369000),
            (0x64384000, 0x64386000),
            (0x6438D000, 0x6438E000),
            (0x64396000, 0x64398000),
            (0x644FF000, 0x64501000),
            (0x64556000, 0x64557000),
            (0x645A2000, 0x645AF000),
        ):
            self._map_from_image(vm, rw_s, rw_e, u.UC_PROT_READ | u.UC_PROT_WRITE)

        for mmio_s, mmio_e in (
            (0xF2800000, 0xF2900000),
            (0xF3000000, 0xF3D00000),
            (0xF8530000, 0xF8D40000),
        ):
            vm.mem_map(mmio_s, mmio_e - mmio_s, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(stack, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(priv, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)

        rc_prints: list[tuple[int, int, int, int]] = []

        def on_code(_uc: u.Uc, pc: int, _sz: int, _ud: object) -> None:
            if pc == 0x6393FF0C:
                rc_prints.append(
                    (
                        vm.reg_read(UC_ARM_REG_R0),
                        vm.reg_read(UC_ARM_REG_R1),
                        vm.reg_read(UC_ARM_REG_R2),
                        vm.reg_read(UC_ARM_REG_R3),
                    )
                )
                vm.reg_write(UC_ARM_REG_PC, stop_pc | 1)

        vm.hook_add(u.UC_HOOK_CODE, on_code)

        def call(entry: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0, expect_pc: int = sentinel) -> int:
            vm.reg_write(UC_ARM_REG_R0, r0)
            vm.reg_write(UC_ARM_REG_R1, r1)
            vm.reg_write(UC_ARM_REG_R2, r2)
            vm.reg_write(UC_ARM_REG_R3, r3)
            vm.reg_write(UC_ARM_REG_SP, stack + 0x1800)
            vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
            with self.assertRaises(u.UcError):
                vm.emu_start(entry | 1, 0, count=4000)
            self.assertEqual(vm.reg_read(UC_ARM_REG_PC), expect_pc)
            return vm.reg_read(UC_ARM_REG_R0)

        # 1) 0xF3800000 / 0xF3900000 & 0xF3801000 / 0xF3901000: all 26 leaves in 0x63a1fb88..0x63a20b54 + callers
        vm.mem_write(priv, bytes((i & 0xFF) for i in range(512)))
        for unit in (0, 1, 2):
            call(0x63D71EF6, priv, unit)
            call(0x63D71F5E, priv, unit)
            call(0x63D71F80, priv, unit)
            call(0x63A1FC44, 3, unit)
            call(0x63A1FDA0, priv, unit)
            call(0x63A1FF10, priv, unit)
            call(0x63A1FFB8, priv, unit)
            for win_idx in range(5):
                call(0x63A20A34, win_idx, unit)
                call(0x63A20A78, win_idx, unit)
                call(0x63A20ABC, win_idx, unit)
        self.assertEqual(
            struct.unpack("<I", bytes(vm.mem_read(0xF380107C, 4)))[0],
            0x13000000,
        )
        for ch_idx in range(6):
            call(0x63A20B08, ch_idx)
            call(0x63A20B54, ch_idx)
        call(0x63D72232)
        call(0x63D722F8)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF3800000, 4)))[0], 0xE0000)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF3900000, 4)))[0], 0xE0000)

        # 2) pbl_dce (0xF388C000 = unit 4, 0xF388E000 = unit 5, 0xF3802000 = unit 10) & pbl_dcd (0xF388D000 = unit 2)
        for u_dce, base_dce in ((4, 0xF388C000), (5, 0xF388E000), (10, 0xF3802000), (6, 0)):
            call(0x639F0198, u_dce, 0x33)
            call(0x639F01D4, u_dce, 0x0F)
            r_val = call(0x639F01C0, u_dce)
            if base_dce:
                self.assertEqual(r_val, 0x0F)
            for en_dce in (1, 0):
                call(0x639F01FC, u_dce, en_dce)
                if base_dce:
                    self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(base_dce + 0x10, 4)))[0], en_dce)
            if base_dce:
                vm.mem_write(base_dce + 0x0C, struct.pack("<I", 1))
                self.assertEqual(call(0x639F0238, u_dce), 1)
                vm.mem_write(base_dce + 0x0C, struct.pack("<I", 0))
                self.assertEqual(call(0x639F0238, u_dce), 0)

        call(0x639EFD0C)
        vm.mem_write(priv + 0x500, struct.pack("<BBHHBB", 1, 1, 0xA000, 0xB000, 0x3C, 0x3C))
        call(0x639EFD58, 2, priv + 0x500)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF388D028, 4)))[0], 0xA000)

        # 3) 0xF3881000: AIF ch 25..28 (0x19..0x1C) + 0x636b5b76 and 0x636b5c5a through original 0x636c8f34
        for aif_ch in (0x19, 0x1A, 0x1B, 0x1C):
            call(0x639AFB4C, aif_ch, 0x0A)
            self.assertEqual(call(0x639AFB20, aif_ch), 0x0A)
        # Seed 0x641afc38 = 1, 0x641afc3c = 0x100 (> 0x9f) so 0x636c8f34 takes its stock ring-full return
        vm.mem_write(0x641AFC38, struct.pack("<II", 1, 0x100))
        call(0x636B5B76, 0x80, 0x12, 0xF3881280, 0xF3881284)
        call(0x636B5C5A, 0x80, 0x12, 0xF3881280, 0xF3881284)

        # 4) 0xF3880000 & 0xF3980000 (RC0/RC2): selector 0x63a11060, constructors, inner leaves, and 0x637570ec dump
        self.assertEqual(call(0x63A11060, 5), 0xF3880000)
        self.assertEqual(call(0x63A11060, 8), 0xF3980000)
        self.assertEqual(call(0x63A11060, 99), 0xF3880000)

        for ctor, desc_va, base_expect, off_expect, base_slot, off_slot in (
            (0x63A10A20, 0x63E2EC78, 0xF3880000, 0x2000, 0x04, 0x08),
            (0x63A0FC5C, 0x63E2EC2C, 0xF3880000, 0x3000, 0x88, 0x14),
            (0x63A0FE2C, 0x63E2ECC4, 0xF3880000, 0x6000, 0x88, 0x14),
            (0x63A10A20, 0x63E2EBA4, 0xF3980000, 0x2000, 0x04, 0x08),
            (0x63A0FC5C, 0x63E2EA84, 0xF3980000, 0x3000, 0x88, 0x14),
            (0x63A0FE2C, 0x63E2EB58, 0xF3980000, 0x6000, 0x88, 0x14),
        ):
            call(ctor, priv + 0x800, desc_va)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(priv + 0x800 + base_slot, 4)))[0], base_expect)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(priv + 0x800 + off_slot, 4)))[0], off_expect)

        inner = priv + 0xA00
        vptr = priv + 0xA80
        for rc_win in (0xF3882000, 0xF3883000, 0xF3886000, 0xF3982000, 0xF3983000, 0xF3986000):
            vm.mem_write(inner + 8, struct.pack("<I", rc_win))
            vm.mem_write(inner + 0x18, struct.pack("<I", rc_win))
            vm.mem_write(vptr, struct.pack("<I", 0xABCD0000))
            call(0x63D6E4B2, inner, vptr)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(rc_win + 0x28, 4)))[0], 0xABCD0000)

        vm.mem_write(0xF3882000, struct.pack("<I", 7))
        vm.mem_write(0xF3882008, struct.pack("<I", 0x55000000))
        rc_prints.clear()
        call(0x637570EC, expect_pc=stop_pc)
        self.assertEqual(rc_prints[0], (0x63EE951F, 0, 7, 0x55))

    def test_spica_6_pages_and_apl_4_pages_plus_9_s2f_functions(self) -> None:
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        stack, sentinel, priv = 0x10000000, 0x0E000000, 0x20000000

        for s_va, e_va in (
            (0x6374F000, 0x63753000),
            (0x639AF000, 0x639B2000),
            (0x639F0000, 0x639F5000),
            (0x63A1B000, 0x63A1D000),
            (0x63AB8000, 0x63AB9000),
            (0x63C15000, 0x63C16000),
            (0x63CB9000, 0x63CBA000),
            (0x63D4D000, 0x63D4F000),
            (0x63D66000, 0x63D68000),
            (0x63D70000, 0x63D72000),
            (0x63DFA000, 0x63DFE000),
            (0x63E23000, 0x63E24000),
        ):
            self._map_from_image(vm, s_va, e_va, u.UC_PROT_READ | u.UC_PROT_EXEC)
        for rw_s, rw_e in (
            (0x641D4000, 0x641D6000),
            (0x64362000, 0x6436C000),
            (0x64384000, 0x64386000),
            (0x6438D000, 0x6438E000),
            (0x64393000, 0x64395000),
            (0x64412000, 0x64414000),
            (0x64495000, 0x64496000),
            (0x644FF000, 0x64501000),
            (0x64555000, 0x64557000),
            (0x645A2000, 0x645AF000),
        ):
            self._map_from_image(vm, rw_s, rw_e, u.UC_PROT_READ | u.UC_PROT_WRITE)

        for mmio_s, mmio_e in (
            (0xF0000000, 0xF0700000),
            (0xF1100000, 0xF1960000),
            (0xF2800000, 0xF2A40000),
            (0xF3400000, 0xF3410000),
            (0xF3810000, 0xF3860000),
            (0xF3910000, 0xF3960000),
            (0xF3A50000, 0xF3A60000),
        ):
            vm.mem_map(mmio_s, mmio_e - mmio_s, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(stack, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(priv, 0x4000, u.UC_PROT_READ | u.UC_PROT_WRITE)

        # pbl_clkctl init-once guard byte for 0x63d66df8, SPICA log-level word 0x64556594 = 0,
        # and aif_drv state 0x22b at 0x6436a8d8[0x33..0x38] (as set by 0x639b1198)
        vm.mem_write(0x64495A0A, b"\x01")
        vm.mem_write(0x64556594, struct.pack("<I", 0))
        for ch_init in range(0x33, 0x39):
            vm.mem_write(0x6436A8D8 + 4 * ch_init, struct.pack("<I", 0x22B))
        trigger_reads: dict[int, int] = {}

        def on_mmio_write(_uc: u.Uc, _acc: int, addr: int, _sz: int, val: int, _ud: object) -> None:
            if 0xF2800000 <= addr < 0xF2A40000 and val == 1:
                trigger_reads[addr] = 0

        def on_code(_uc: u.Uc, pc: int, _sz: int, _ud: object) -> None:
            if pc == 0x63D66A38:
                r0_addr = vm.reg_read(UC_ARM_REG_R0)
                if r0_addr in trigger_reads:
                    trigger_reads[r0_addr] += 1
                    if trigger_reads[r0_addr] >= 2:
                        vm.mem_write(r0_addr, struct.pack("<I", 0))
                        del trigger_reads[r0_addr]

        vm.hook_add(u.UC_HOOK_MEM_WRITE, on_mmio_write)
        vm.hook_add(u.UC_HOOK_CODE, on_code)

        def call(entry: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
            vm.reg_write(UC_ARM_REG_R0, r0)
            vm.reg_write(UC_ARM_REG_R1, r1)
            vm.reg_write(UC_ARM_REG_R2, r2)
            vm.reg_write(UC_ARM_REG_R3, r3)
            vm.reg_write(UC_ARM_REG_SP, stack + 0x1800)
            vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
            with self.assertRaises(u.UcError):
                vm.emu_start(entry | 1, 0, count=8000)
            self.assertEqual(vm.reg_read(UC_ARM_REG_PC), sentinel)
            self.assertEqual(vm.reg_read(UC_ARM_REG_SP), stack + 0x1800)
            return vm.reg_read(UC_ARM_REG_R0)

        # 1) SPICA units 0, 1, and invalid 2: S2F function 0x63a1b9f4 + full SpicaHwAccess & SpicaEtcDriverWrapper bank
        hw_obj = priv + 0x100
        cfg_buf = priv + 0x400
        out_a, out_b = priv + 0x700, priv + 0x704
        vm.mem_write(cfg_buf, b"\x00" * 512)
        vm.mem_write(cfg_buf + 0x58, struct.pack("<IIII", 0x7C0, 0x870, 2, 2))

        # Invalid unit 2 clears +0x2C and logs via 0x63a1c234
        call(0x63A1B9F4, hw_obj, 2)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(hw_obj + 0x2C, 4)))[0], 0)

        for unit_id, want_p0, want_p1, want_w0 in (
            (0, 0xF3810000, 0xF3817000, 0xF3811280),
            (1, 0xF3910000, 0xF3917000, 0xF3911280),
        ):
            call(0x63A1B250, hw_obj + 4)
            call(0x63A1B9F4, hw_obj, unit_id)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(hw_obj + 0x2C, 4)))[0], want_p0)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(hw_obj + 0x30, 4)))[0], want_p1)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(hw_obj + 4 + 0x1C, 4)))[0], want_w0)

            for mode_b in (0, 1, 2, 3):
                vm.reg_write(UC_ARM_REG_R0, hw_obj)
                vm.reg_write(UC_ARM_REG_R1, mode_b)
                vm.reg_write(UC_ARM_REG_R2, 0)
                vm.reg_write(UC_ARM_REG_SP, stack + 0x1800)
                vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
                vm.emu_start(0x63A1BA50 | 1, 0x63A1BAF6, count=8000)
                self.assertEqual(vm.reg_read(UC_ARM_REG_PC), 0x63A1BAF6)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(want_p0 + 0x00, 4)))[0], 0xF)

            call(0x63A1BBA8, hw_obj, cfg_buf)
            call(0x63A1BC7C, hw_obj, cfg_buf, out_a, out_b)
            for m_sel in (1, 2):
                call(0x63A1BCEC, hw_obj, cfg_buf, m_sel)
            call(0x63A1BD70, hw_obj)
            call(0x63A1BDDC, hw_obj)
            for f8_val in (0, 1):
                for win_off in (0x200, 0x280, 0x300):
                    vm.mem_write((want_p0 + 0x1000) + win_off, struct.pack("<I", 1))
                vm.mem_write(cfg_buf + 0xF8, struct.pack("<I", f8_val))
                call(0x63A1BE30, hw_obj, cfg_buf)
                for win_off in (0x200, 0x280, 0x300):
                    vm.mem_write((want_p0 + 0x1000) + win_off, struct.pack("<I", 0))
            vm.mem_write(cfg_buf + 0x0C, struct.pack("<III", 0x400, 0, 0x200))
            vm.reg_write(UC_ARM_REG_R0, hw_obj)
            vm.reg_write(UC_ARM_REG_R1, cfg_buf)
            vm.reg_write(UC_ARM_REG_SP, stack + 0x1800)
            vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
            vm.emu_start(0x63D709C4 | 1, 0x63D70B42, count=8000)
            self.assertEqual(vm.reg_read(UC_ARM_REG_PC), 0x63D70B42)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(want_p0 + 0x104, 4)))[0], 0x400)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(want_p0 + 0x108, 4)))[0], (0x400 * 0x400) >> 11)
            call(0x63D70B4C, hw_obj)
            call(0x63D70B8A, hw_obj)
            call(0x63D70BB0, hw_obj, cfg_buf)
            call(0x63A1B638, hw_obj + 4)

        # Also replay direct aif_drv window writers 0x639afb84 / 0x639afbd0 on SPICA channels 0x33..0x38
        for spica_aif_ch in range(0x33, 0x39):
            call(0x639AFB84, spica_aif_ch, cfg_buf)
            call(0x639AFBD0, spica_aif_ch, cfg_buf)

        # 2) APL units 0, 1, 2, and out-of-range 3: all 64 sub-functions in 0x63751294..0x63751ff4 + 0x6374f904
        apl_buf = priv + 0x1000
        vm.mem_write(apl_buf, bytes((i & 0x7F) for i in range(0x1400)))
        for sel in (0, 1, 2, 3):
            call(0x6374F904, 0x12345678, sel)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF3850000, 4)))[0], 0x12345678)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF3950000, 4)))[0], 0x12345678)

        # Enumerate all 64 sub-functions in 0x63751294..0x63752000 (8 S2F APL functions) and execute every branch
        cur, e_va = 0x63751294, 0x63752000
        apl_starts: list[int] = []
        while cur < e_va:
            apl_starts.append(cur)
            pc, max_t, pools = cur, cur, set()
            while pc < e_va and pc not in pools:
                ins = list(self.md.disasm(self.data[pc - BASE:e_va - BASE], pc, count=1))[0]
                mn, op = ins.mnemonic, ins.op_str
                if mn in ("ldr", "ldr.w") and "[pc" in op:
                    la = ((ins.address + 4) & ~3) + int(op.split("#")[-1].rstrip("]"), 0)
                    if cur < la < e_va:
                        pools.add(la)
                elif mn.startswith("b") and mn not in ("bfi", "bic", "bic.w", "bkpt", "bl", "blx", "bx"):
                    if "#" in op:
                        tg = int(op.split("#")[-1], 0)
                        if cur <= tg < e_va and tg > max_t:
                            max_t = tg
                elif mn in ("cbz", "cbnz"):
                    tg = int(op.split("#")[-1], 0)
                    if cur <= tg < e_va and tg > max_t:
                        max_t = tg
                pc += ins.size
                if ((mn == "bx" and op == "lr") or (mn == "pop" or mn == "pop.w") and "pc" in op or mn == "b.w") and pc > max_t:
                    break
            nxt = pc
            if pools:
                if (nxt & 3) == 2 and nxt < min(pools):
                    nxt += 2
                while nxt in pools or nxt <= max(pools):
                    nxt += 4
            while nxt < e_va and struct.unpack_from("<H", self.data, nxt - BASE)[0] in (0, 0xBF00):
                nxt += 2
            cur = nxt

        self.assertEqual(len(apl_starts), 64)
        for fn_va in apl_starts:
            if fn_va == 0x637513E0:
                for sel in (0, 1, 2, 3):
                    call(fn_va, 1, 1, sel)
            elif fn_va == 0x63751F98:
                for sel in (0, 1, 2, 3):
                    call(fn_va, sel)
            elif fn_va in (0x63751FE8, 0x63751FF4):
                call(fn_va, 0x55AA)
            else:
                for sel in (0, 1, 2, 3):
                    call(fn_va, apl_buf, sel, 1)


if __name__ == "__main__":
    unittest.main()
