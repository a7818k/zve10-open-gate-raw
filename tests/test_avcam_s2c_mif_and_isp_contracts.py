"""Unicorn contract verification for S2C MIF pages and 13 ISP/checker functions (E5000)."""
from __future__ import annotations

import hashlib
import os
import struct
import unittest
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
import unicorn as u
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_SP,
)

from project_paths import PROJECT_ROOT

BASE = 0x635C6000
IMAGE_SIZE = 16_674_456
IMAGE_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
PRINT_HELPER = 0x6393FF0C

STACK_PAGE = 0x10000000
ARG_PAGE = 0x10001000
SENTINEL_PAGE = 0x10002000

ARGS_REGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
CALLEE_SAVED = (UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7)


def _find_avcam_image() -> Path | None:
    env_override = os.environ.get("AVCAM_BIN_PATH")
    if env_override:
        p = Path(env_override)
        return p if p.is_file() else None
    roots = [PROJECT_ROOT]
    common_git = PROJECT_ROOT / ".git"
    if common_git.is_file():
        text = common_git.read_text(encoding="utf-8", errors="replace").strip()
        if text.startswith("gitdir:"):
            git_dir = Path(text.split(":", 1)[1].strip())
            if not git_dir.is_absolute():
                git_dir = (PROJECT_ROOT / git_dir).resolve()
            if git_dir.parent.name == "worktrees":
                roots.append(git_dir.parent.parent.parent)
    rel_candidates = (
        Path("firmware/u16147/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin"),
        Path("artifacts/qemu-a6400/capture-20261117/run/av-cam.bin"),
        Path("firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin"),
    )
    for root in roots:
        for rel in rel_candidates:
            candidate = root / rel
            if candidate.is_file() and candidate.stat().st_size == IMAGE_SIZE:
                return candidate
    return None


def _walk_thumb(blob: bytes, base: int, start: int, end: int) -> set[int]:
    out: set[int] = set()
    pc = start
    while pc < end:
        out.add(pc)
        hw = struct.unpack_from("<H", blob, pc - base)[0]
        pc += 4 if (hw >> 11) in (0x1D, 0x1E, 0x1F) else 2
    if pc != end:
        raise AssertionError(f"Walk {start:#x}..{end:#x} ended at {pc:#x}")
    return out


def _run_thumb(
    image: bytes,
    entry: int,
    regs: tuple[int, ...],
    code_windows: list[tuple[int, int]],
    read_ranges: list[tuple[int, int]],
    write_ranges: list[tuple[int, int]],
    stops: set[int],
    private_mem: dict[int, bytes],
    mmio_pages: tuple[int, ...] = (),
    executed_sink: set[int] | None = None,
    limit: int = 2000,
) -> tuple[tuple[object, ...], list[tuple[int, str, int, int, int | None]], dict[int, bytes]]:
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    mapped_pages: set[int] = set()
    for lo, hi in code_windows + read_ranges + write_ranges:
        for pg in range(lo & ~0xFFF, ((hi - 1) & ~0xFFF) + 0x1000, 0x1000):
            if BASE <= pg < BASE + len(image):
                mapped_pages.add(pg)
    for addr, raw in private_mem.items():
        for pg in range(addr & ~0xFFF, ((addr + max(1, len(raw)) - 1) & ~0xFFF) + 0x1000, 0x1000):
            if BASE <= pg < BASE + len(image):
                mapped_pages.add(pg)
    for stop_va in stops:
        if BASE <= stop_va < BASE + len(image):
            mapped_pages.add(stop_va & ~0xFFF)

    for pg in sorted(mapped_pages):
        vm.mem_map(pg, 0x1000, u.UC_PROT_ALL)
        chunk = image[pg - BASE : pg - BASE + 0x1000]
        if len(chunk) < 0x1000:
            chunk = chunk + b"\x00" * (0x1000 - len(chunk))
        vm.mem_write(pg, chunk)

    for pg in (STACK_PAGE, ARG_PAGE, SENTINEL_PAGE):
        vm.mem_map(pg, 0x1000, u.UC_PROT_ALL)
        vm.mem_write(pg, b"\xde\xde" * 0x800)

    for mmio_pg in mmio_pages:
        vm.mem_map(mmio_pg, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_write(mmio_pg, b"\x00" * 0x1000)

    for addr, raw in private_mem.items():
        vm.mem_write(addr, raw)

    sp0 = STACK_PAGE + 0x800
    vm.reg_write(UC_ARM_REG_SP, sp0)
    vm.reg_write(UC_ARM_REG_LR, SENTINEL_PAGE | 1)
    saved_expected = tuple(0xC5C50000 | r for r in CALLEE_SAVED)
    for r, val in zip(CALLEE_SAVED, saved_expected):
        vm.reg_write(r, val)
    for r, val in zip(ARGS_REGS, regs):
        vm.reg_write(r, val & 0xFFFFFFFF)

    allowed_reads = list(code_windows) + list(read_ranges) + [
        (STACK_PAGE, STACK_PAGE + 0x1000),
        (ARG_PAGE, ARG_PAGE + 0x1000),
    ] + [(pg, pg + 0x1000) for pg in mmio_pages]
    allowed_writes = list(write_ranges) + [
        (STACK_PAGE, STACK_PAGE + 0x1000),
        (ARG_PAGE, ARG_PAGE + 0x1000),
    ] + [(pg, pg + 0x1000) for pg in mmio_pages]

    mmio_events: list[tuple[int, str, int, int, int | None]] = []
    outcome: dict[str, tuple[object, ...]] = {}

    def _inside(ranges: list[tuple[int, int]], addr: int, size: int) -> bool:
        return any(lo <= addr and addr + size <= hi for lo, hi in ranges)

    def _on_code(_vm: u.Uc, pc: int, size: int, _user: object) -> None:
        if pc == SENTINEL_PAGE:
            outcome["stop"] = (
                "return",
                vm.reg_read(UC_ARM_REG_R0),
                vm.reg_read(UC_ARM_REG_SP) - sp0,
                tuple(vm.reg_read(r) for r in CALLEE_SAVED),
            )
            vm.emu_stop()
            return
        if pc in stops:
            outcome["stop"] = (
                "stop",
                pc,
                tuple(vm.reg_read(r) for r in ARGS_REGS),
                vm.reg_read(UC_ARM_REG_LR),
                vm.reg_read(UC_ARM_REG_SP) - sp0,
                tuple(vm.reg_read(r) for r in CALLEE_SAVED),
            )
            vm.emu_stop()
            return
        if not _inside(code_windows, pc, size):
            raise AssertionError(f"Execution left allowed code windows at {pc:#x}")
        if executed_sink is not None:
            executed_sink.add(pc)

    def _on_mem(_vm: u.Uc, access: int, addr: int, size: int, value: int, _user: object) -> None:
        is_write = access == u.UC_MEM_WRITE
        table = allowed_writes if is_write else allowed_reads
        if not _inside(table, addr, size):
            kind = "write" if is_write else "read"
            raise AssertionError(f"Disallowed {kind} at {addr:#x} size={size}")
        if any(pg <= addr and addr + size <= pg + 0x1000 for pg in mmio_pages):
            pc = vm.reg_read(UC_ARM_REG_PC)
            mmio_events.append((pc, "write" if is_write else "read", addr, size, value & 0xFFFFFFFF if is_write else None))

    vm.hook_add(u.UC_HOOK_CODE, _on_code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, _on_mem)
    vm.emu_start(entry | 1, 0, count=limit)
    if "stop" not in outcome:
        raise AssertionError(f"Entry {entry:#x} did not reach sentinel or stop within {limit} instructions")
    stop = outcome["stop"]
    if stop[-1] != saved_expected:
        raise AssertionError(f"Callee-saved registers corrupted at {entry:#x}: {stop[-1]}")
    post_mmio = {pg: bytes(vm.mem_read(pg, 0x1000)) for pg in mmio_pages}
    return stop, mmio_events, post_mmio


class TestAvcamS2cMifAndIspContracts(unittest.TestCase):
    """Offline synthetic + real-image Unicorn checks for E5000 (Slot 3 S2C)."""

    def test_constructed_mif_rmw_and_lut_packer_contract(self) -> None:
        """Offline CI self-check using constructed ARMv7 Thumb-2 bytes matching MIF RMW leaves."""
        # Exact bytes of 0x63cdd7a2..0x63cdd7ce:
        # str.w r1,[r0,#0x138]; bx lr; str.w r1,[r0,#0x144]; bx lr; str.w r1,[r0,#0x148]; bx lr;
        # ldr.w r3,[r0,#0x160]; bfi r3,r1,#0,#1; str.w r3,[r0,#0x160]; bx lr;
        # ldr.w r3,[r0,#0x160]; bfi r3,r1,#16,#14; str.w r3,[r0,#0x160]; bx lr
        code = bytes.fromhex(
            "c0f838117047"
            "c0f844117047"
            "c0f848117047"
            "d0f8603161f30003c0f860317047"
            "d0f8603161f31d43c0f860317047"
        )
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        code_va, mmio_va, ret_va, sp_va = 0x20000000, 0xF3122000, 0x20002000, 0x20001800
        for pg in (code_va, 0x20001000, ret_va, mmio_va):
            vm.mem_map(pg, 0x1000, u.UC_PROT_ALL)
        vm.mem_write(code_va, code)
        vm.mem_write(mmio_va + 0x160, struct.pack("<I", 0xC000FFFE))

        for off, arg in ((0x12, 1), (0x20, 0x3FFF)):
            vm.reg_write(UC_ARM_REG_R0, mmio_va)
            vm.reg_write(UC_ARM_REG_R1, arg)
            vm.reg_write(UC_ARM_REG_SP, sp_va)
            vm.reg_write(UC_ARM_REG_LR, ret_va | 1)
            vm.emu_start((code_va + off) | 1, ret_va, count=20)
        word_160 = struct.unpack("<I", bytes(vm.mem_read(mmio_va + 0x160, 4)))[0]
        self.assertEqual(word_160, 0xFFFF_FFFF)

    def test_real_avcam_mif_pages_and_13_s2c_functions(self) -> None:
        """Full Unicorn original-code verification against av-cam.bin (90d515cf...)."""
        img_path = _find_avcam_image()
        if img_path is None:
            self.skipTest("Local av-cam.bin not present; skipping real-image Unicorn replay")

        img = img_path.read_bytes()
        self.assertEqual(len(img), IMAGE_SIZE)
        self.assertEqual(hashlib.sha256(img).hexdigest(), IMAGE_SHA256)

        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

        # 1. Whole-image scan of 0xf3122000..0xf3123fff: prove only the 6 MIF pool words are loaded.
        raw_hits: list[tuple[int, int]] = []
        for off in range(0, len(img) - 3, 2):
            w = struct.unpack_from("<I", img, off)[0]
            if 0xF3122000 <= w <= 0xF3123FFF:
                raw_hits.append((BASE + off, w))
        mif_pool_vas = {0x6378AF40, 0x6378AF44, 0x6378AF68, 0x6378AF6C, 0x6378AFE0, 0x6378AFE4}
        self.assertEqual({va for va, w in raw_hits if w in (0xF3122000, 0xF3123000)}, mif_pool_vas)
        self.assertEqual(len(raw_hits), 22)

        # Verify zero MOVW/MOVT #0xf312 in code 0x635c6000..0x63dd6000.
        mov_hits = 0
        for off in range(0, 0x63DD6000 - BASE - 3, 2):
            h1, h2 = struct.unpack_from("<HH", img, off)
            if (h1 & 0xFBF0) in (0xF240, 0xF2C0):
                imm16 = ((h1 & 0xF) << 12) | (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
                if imm16 == 0xF312:
                    mov_hits += 1
        self.assertEqual(mov_hits, 0)

        # Verify all 16 other raw hits are Thumb-2 instruction halfword pairs ending with 0xf312 bl/blx.
        for va, _w in raw_hits:
            if va in mif_pool_vas:
                continue
            ins_after = list(md.disasm(img[va + 2 - BASE : va + 6 - BASE], va + 2, 1))
            self.assertEqual(len(ins_after), 1)
            self.assertIn(ins_after[0].mnemonic, ("bl", "blx"))

        executed: set[int] = set()

        # 2. Replay all 4 MIF routines (0x6378af24, 0x6378af4c, 0x6378af74, 0x6378afec) + 0x63cdd796..0x63cdd7ce.
        mif_code = [
            (0x6378AF24, 0x6378AF40),
            (0x6378AF4C, 0x6378AF68),
            (0x6378AF74, 0x6378AFDE),
            (0x6378AFEC, 0x6378B01C),
            (0x63CDD796, 0x63CDD79A),
            (0x63CDD79C, 0x63CDD7D0),
        ]
        mif_reads = [(0x6378AF40, 0x6378AF4C), (0x6378AF68, 0x6378AF74), (0x6378AFE0, 0x6378AFEC), (0x6378B01C, 0x6378B020)]

        for sel, page in ((0, 0xF3122000), (1, 0xF3123000)):
            stop, ev, _ = _run_thumb(
                img, 0x6378AF24, (0, 0x12345678, sel, 0),
                mif_code, mif_reads, [], {PRINT_HELPER}, {}, (page,), executed,
            )
            self.assertEqual(stop[0], "return")
            self.assertEqual(ev, [(0x63CDD796, "write", page, 4, 0x12345678)])

            stop, ev, _ = _run_thumb(
                img, 0x6378AF4C, (0, sel ^ 1, sel, 0),
                mif_code, mif_reads, [], {PRINT_HELPER}, {}, (page,), executed,
            )
            self.assertEqual(stop[0], "return")
            self.assertEqual(ev, [(0x63CDD79C, "write", page + 0x130, 4, sel ^ 1)])

            rec = struct.pack("<II4xBBBxHH", sel, 1, 0xA5, 0x3C, 0x91, 0x7BEE, 0x4321)
            stop, ev, post = _run_thumb(
                img, 0x6378AFEC, (0x77, ARG_PAGE, 0, 0),
                mif_code, mif_reads, [], {PRINT_HELPER},
                {ARG_PAGE: rec, page + 0x160: struct.pack("<I", 0xC000ACA0)},
                (page,), executed,
            )
            self.assertEqual(stop[:3], ("return", page, 0))
            expected_160 = (0xC000ACA0 & ~1 & ~(0x3FFF << 16)) | 1 | ((0x7BEE & 0x3FFF) << 16)
            self.assertEqual(struct.unpack_from("<I", post[page], 0x130)[0], 1)
            self.assertEqual(struct.unpack_from("<I", post[page], 0x138)[0], 0xA5)
            self.assertEqual(struct.unpack_from("<I", post[page], 0x148)[0], 0x3C)
            self.assertEqual(struct.unpack_from("<I", post[page], 0x160)[0], expected_160)
            self.assertEqual(struct.unpack_from("<I", post[page], 0x144)[0], 0x4321)

        # Skip branch [r1] == 2 in SetMIFDrive (0x6378afec) and invalid-selector tail-calls to 0x6393ff0c
        stop, ev, _ = _run_thumb(
            img, 0x6378AFEC, (0x55, ARG_PAGE, 0, 0),
            mif_code, mif_reads, [], {PRINT_HELPER},
            {ARG_PAGE: struct.pack("<II", 2, 0)}, (), executed,
        )
        self.assertEqual(stop[:3], ("return", 0x55, 0))
        self.assertEqual(ev, [])

        for fn_va, args, priv, exp_fmt in (
            (0x6378AF24, (0, 1, 2, 0), {}, 0x63EF58C8),
            (0x6378AF4C, (0, 1, 5, 0), {}, 0x63EF58F6),
            (0x6378AF74, (0, ARG_PAGE, 0, 0), {ARG_PAGE: struct.pack("<I", 3)}, 0x63EF5928),
            (0x6378AFEC, (0, ARG_PAGE, 0, 0), {ARG_PAGE: struct.pack("<II", 0, 2)}, 0x63EF5956),
        ):
            stop, _, _ = _run_thumb(img, fn_va, args, mif_code, mif_reads, [], {PRINT_HELPER}, priv, (), executed)
            self.assertEqual(stop[0], "stop")
            self.assertEqual(stop[1], PRINT_HELPER)
            self.assertEqual(stop[2][0], exp_fmt)
            self.assertEqual(stop[3], SENTINEL_PAGE | 1)
            self.assertEqual(stop[4], 0)

        for lo, hi in (
            (0x6378AF24, 0x6378AF3E),
            (0x6378AF4C, 0x6378AF66),
            (0x6378AF74, 0x6378AFDE),
            (0x6378AFEC, 0x6378B01C),
            (0x63CDD796, 0x63CDD79A),
            (0x63CDD79C, 0x63CDD7D0),
        ):
            self.assertTrue(_walk_thumb(img, BASE, lo, hi).issubset(executed))

        # 3. Replay CamPig/IIF descriptor initializers: 0x6375af74 (+0x6375af90), 0x6375afb0, 0x6375afec, 0x6375c298.
        desc_code = [
            (0x6375AF74, 0x6375AF8C),
            (0x6375AF90, 0x6375AFAC),
            (0x6375AFB0, 0x6375AFE8),
            (0x6375AFEC, 0x6375B036),
            (0x6375C298, 0x6375C2C2),
            (0x63CBE094, 0x63CBE098),
        ]
        desc_reads = [
            (0x6375AF8C, 0x6375AF90),
            (0x6375AFAC, 0x6375AFB0),
            (0x6375AFE8, 0x6375AFEC),
            (0x6375B038, 0x6375B03C),
            (0x6375C2C4, 0x6375C2C8),
        ]

        for entry, w4, w8 in ((0x6375AF74, 0x1700, 0x1700), (0x6375AF90, 0x1400, 0x1500)):
            vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
            stop, _, _ = _run_thumb(
                img, entry, (ARG_PAGE, 0, 0, 0), desc_code, desc_reads, [], set(),
                {ARG_PAGE: b"\xaa" * 0x40}, (), executed,
            )
            self.assertEqual(stop[0], "return")
            del vm

        # Verify exact written descriptor fields by mapping a second RW output page
        OUT_PAGE = 0xF3000000  # used here purely as tracked RW probe page for _run_thumb byte readback
        for entry, w4, w8 in ((0x6375AF74, 0x1700, 0x1700), (0x6375AF90, 0x1400, 0x1500)):
            _, _, post = _run_thumb(img, entry, (OUT_PAGE, 0, 0, 0), desc_code, desc_reads, [], set(), {}, (OUT_PAGE,), executed)
            self.assertEqual(struct.unpack_from("<III", post[OUT_PAGE], 4), (w4, w8, 0))
            self.assertEqual(struct.unpack_from("<I", post[OUT_PAGE], 0x10)[0], 0xF3120000)

        for sel, exp_base, exp_off, exp_flag in (
            (0, 0xF3000000, 0x1600, 0x20000000),
            (1, 0xF3100000, 0x9600, 0x40000000),
            (2, 0xF3000000, 0x1600, 0x20000000),
        ):
            _, _, post = _run_thumb(img, 0x6375AFB0, (OUT_PAGE, sel, 0, 0), desc_code, desc_reads, [], set(), {}, (OUT_PAGE,), executed)
            self.assertEqual(struct.unpack_from("<II", post[OUT_PAGE], 4), (exp_off, exp_off))
            self.assertEqual(struct.unpack_from("<II", post[OUT_PAGE], 0x10), (exp_base, exp_flag))

        for sel, exp_base, w4, w8, w18, w1c in (
            (0, 0xF3000000, 0x1000, 0x1100, 0x20000000, 0),
            (1, 0xF3100000, 0x9000, 0x9100, 0x40000000, 1),
            (5, 0xF3000000, 0x1000, 0x1100, 0x20000000, 0),
        ):
            _, _, post = _run_thumb(img, 0x6375AFEC, (OUT_PAGE, sel, 0, 0), desc_code, desc_reads, [], set(), {}, (OUT_PAGE,), executed)
            self.assertEqual(struct.unpack_from("<II", post[OUT_PAGE], 4), (w4, w8))
            self.assertEqual(struct.unpack_from("<I", post[OUT_PAGE], 0x10)[0], exp_base)
            self.assertEqual(struct.unpack_from("<II", post[OUT_PAGE], 0x18), (w18, w1c))

        for src_word, exp_bool in ((0, 0), (1, 1), (2, 0), (0x80000000, 0), (0xFFFFFFFF, 0)):
            _, _, post = _run_thumb(
                img, 0x6375C298, (OUT_PAGE, ARG_PAGE, 0, 0), desc_code, desc_reads, [], set(),
                {OUT_PAGE: b"\xff" * 0x30, ARG_PAGE + 0x30: struct.pack("<I", src_word)},
                (OUT_PAGE,), executed,
            )
            self.assertEqual(struct.unpack_from("<I", post[OUT_PAGE], 4)[0], 0xF3120000)
            self.assertEqual(struct.unpack_from("<5I", post[OUT_PAGE], 0x0C), (0, 0, 0, 0, 0))
            self.assertEqual(post[OUT_PAGE][0x20], exp_bool)

        for lo, hi in (
            (0x6375AF74, 0x6375AF8C),
            (0x6375AF90, 0x6375AFAC),
            (0x6375AFB0, 0x6375AFE8),
            (0x6375AFEC, 0x6375B036),
            (0x6375C298, 0x6375C2C2),
            (0x63CBE094, 0x63CBE098),
        ):
            self.assertTrue(_walk_thumb(img, BASE, lo, hi).issubset(executed))

        # 4. Replay PQD 7-segment glyph programmer: 0x63afa39c..0x63afa404 and 0x63afa454..0x63afa4c2.
        pqd_code = [
            (0x63AFA39C, 0x63AFA3D0),
            (0x63AFA3D8, 0x63AFA3F8),
            (0x63AFA404, 0x63AFA440),
            (0x63AFA454, 0x63AFA4C2),
        ]
        pqd_reads = [
            (0x63AFA3D0, 0x63AFA3D8),
            (0x63AFA3F8, 0x63AFA404),
            (0x63AFA440, 0x63AFA454),
            (0x63AFA4C4, 0x63AFA4DC),
            (0x645A9BF8, 0x645A9BFC),
            (0x645A20C5, 0x645A21C5),
            (0x64439EA4, 0x64439EA8),
            (0x6449981C, 0x64499864),
        ]
        pqd_writes = [(0x6449981F, 0x6449983F)]
        lut = img[0x645A20C5 - BASE : 0x645A21C5 - BASE]
        src_digits = bytes((i * 3 + 1) & 0x0F for i in range(32))
        priv_pqd = {
            0x64439EA4: struct.pack("<HH", 0x3ABC, 0x7DEF),
            0x6449981D: bytes([0xA5, 0x3A]),
            0x6449983F: bytes([0x5D, 0x00, 0xF3]),
            0x64499842: src_digits,
            0xF3015E00: b"\xff" * 0x44,
        }
        stop, _, post = _run_thumb(
            img, 0x63AFA454, (0, 0, 0, 0),
            pqd_code, pqd_reads, pqd_writes, set(), priv_pqd, (0xF3015000,), executed, limit=5000,
        )
        self.assertEqual(stop[0], "return")
        page_bytes = post[0xF3015000]
        # Verify staged byte swap and 7-segment LUT packing across 0xf3015e1c..0xf3015e3b
        staged = bytearray(32)
        for blk in range(2):
            for k in range(0, 16, 2):
                staged[blk * 16 + k] = src_digits[blk * 16 + k]
                staged[blk * 16 + k + 1] = src_digits[blk * 16 + k + 1]
        for dst_off, st_off in ((0xE1C, 8), (0xE24, 24), (0xE2C, 0), (0xE34, 16)):
            for w_idx in range(2):
                exp_w = sum(lut[staged[st_off + w_idx * 4 + b]] << (8 * b) for b in range(4))
                got_w = struct.unpack_from("<I", page_bytes, dst_off + w_idx * 4)[0]
                self.assertEqual(got_w, exp_w)
        # Verify +0x04, +0x08, +0x0c, +0x10, +0x14, +0x18 BFI updates on 0xf3015e00
        self.assertEqual(struct.unpack_from("<I", page_bytes, 0xE04)[0], (0xFFFFFFFF & ~0x1FFF) | (0x3ABC & 0x1FFF))
        self.assertEqual(struct.unpack_from("<I", page_bytes, 0xE08)[0], (0xFFFFFFFF & ~0x1FFF) | (0x7DEF & 0x1FFF))
        self.assertEqual(struct.unpack_from("<I", page_bytes, 0xE0C)[0], (0xFFFFFFFF & ~0x1F) | (0x3A & 0x1F))
        self.assertEqual(struct.unpack_from("<I", page_bytes, 0xE10)[0], (0xFFFFFFFF & ~0xFF) | 0xA5)
        self.assertEqual(struct.unpack_from("<I", page_bytes, 0xE14)[0], (0xFFFFFFFF & ~0x1F) | (0x5D & 0x1F))
        self.assertEqual(struct.unpack_from("<I", page_bytes, 0xE18)[0], (0xFFFFFFFF & ~0x7F) | (0xF3 & 0x7F))

        for lo, hi in ((0x63AFA39C, 0x63AFA3D0), (0x63AFA3D8, 0x63AFA3F8), (0x63AFA404, 0x63AFA440), (0x63AFA454, 0x63AFA4C2)):
            self.assertTrue(_walk_thumb(img, BASE, lo, hi).issubset(executed))

        # 5. Replay all 6 S2C ParamCheckErr functions: 0x63bd9e04..0x63bd9ea0, 0x63bda4c4, 0x63bda510.
        chk_code = [
            (0x63BE0C7C, 0x63BE0C82),
            (0x63BD9E04, 0x63BD9E2E),
            (0x63BD9E38, 0x63BD9E62),
            (0x63BD9E6C, 0x63BD9E96),
            (0x63BD9EA0, 0x63BD9ECA),
            (0x63BDA4C4, 0x63BDA4FE),
            (0x63BDA510, 0x63BDA54A),
        ]
        chk_reads = [
            (0x63BE0C84, 0x63BE0C88),
            (0x63BD9E30, 0x63BD9E38),
            (0x63BD9E64, 0x63BD9E6C),
            (0x63BD9E98, 0x63BD9EA0),
            (0x63BD9ECC, 0x63BD9ED4),
            (0x63BDA500, 0x63BDA510),
            (0x63BDA54C, 0x63BDA55C),
            (0x64407CFC, 0x64407D0C),
            (0x644083D6, 0x644083D8),
        ]
        for fn_va, saved_va, exp_fmt, exp_name in (
            (0x63BD9E04, 0x64407CFC, 0x63F81B2F, 0x63F859B1),
            (0x63BD9E38, 0x64407D00, 0x63F81B6D, 0x63F85BFE),
            (0x63BD9E6C, 0x64407D04, 0x63F81BB4, 0x63F85E89),
            (0x63BD9EA0, 0x64407D08, 0x63F81BF6, 0x63F8610D),
        ):
            for marker in (0, 2, 0x101):
                stop, _, _ = _run_thumb(
                    img, fn_va, (ARG_PAGE, marker, 0, 0), chk_code, chk_reads, [], {PRINT_HELPER},
                    {ARG_PAGE + 8: b"\x05", saved_va: struct.pack("<I", 9)}, (), executed,
                )
                self.assertEqual(stop[:3], ("return", 0x64407C40, 0))
            # Marker 1 equal -> return
            stop, _, _ = _run_thumb(
                img, fn_va, (ARG_PAGE, 1, 0, 0), chk_code, chk_reads, [], {PRINT_HELPER},
                {ARG_PAGE + 8: b"\x05", saved_va: struct.pack("<I", 5)}, (), executed,
            )
            self.assertEqual(stop[:3], ("return", 0x64407C40, 0))
            # Marker 1 mismatch (including upper bits set on saved u32) -> tail-call 0x6393ff0c
            stop, _, _ = _run_thumb(
                img, fn_va, (ARG_PAGE, 1, 0, 0), chk_code, chk_reads, [], {PRINT_HELPER},
                {ARG_PAGE + 8: b"\x05", saved_va: struct.pack("<I", 0x10005)}, (), executed,
            )
            self.assertEqual(stop[:5], ("stop", PRINT_HELPER, (exp_fmt, exp_name, 0x10005, 5), SENTINEL_PAGE | 1, 0))

        for fn_va, saved_va, exp_fmt, exp_name in (
            (0x63BDA4C4, 0x644083D6, 0x63F8244F, 0x63F8598F),
            (0x63BDA510, 0x644083D7, 0x63F82490, 0x63F86421),
        ):
            for marker in (0, 2):
                stop, _, _ = _run_thumb(
                    img, fn_va, (ARG_PAGE, marker, 0, 0), chk_code, chk_reads, [], {PRINT_HELPER},
                    {ARG_PAGE + 8: b"\x01", saved_va: b"\x00"}, (), executed,
                )
                self.assertEqual(stop[:3], ("return", 0x64407C40, 0))
            for cur_b, req_b in ((0, 0), (2, 255)):
                stop, _, _ = _run_thumb(
                    img, fn_va, (ARG_PAGE, 1, 0, 0), chk_code, chk_reads, [], {PRINT_HELPER},
                    {ARG_PAGE + 8: bytes([req_b]), saved_va: bytes([cur_b])}, (), executed,
                )
                self.assertEqual(stop[:3], ("return", 0x64407C40, 0))
            # cur nonzero (7), req 0 -> (1, 0)
            stop, _, _ = _run_thumb(
                img, fn_va, (ARG_PAGE, 1, 0, 0), chk_code, chk_reads, [], {PRINT_HELPER},
                {ARG_PAGE + 8: b"\x00", saved_va: b"\x07"}, (), executed,
            )
            self.assertEqual(stop[:5], ("stop", PRINT_HELPER, (exp_fmt, exp_name, 1, 0), SENTINEL_PAGE | 1, 0))
            # cur 0, req nonzero (9) -> (0, 1)
            stop, _, _ = _run_thumb(
                img, fn_va, (ARG_PAGE, 1, 0, 0), chk_code, chk_reads, [], {PRINT_HELPER},
                {ARG_PAGE + 8: b"\x09", saved_va: b"\x00"}, (), executed,
            )
            self.assertEqual(stop[:5], ("stop", PRINT_HELPER, (exp_fmt, exp_name, 0, 1), SENTINEL_PAGE | 1, 0))

        for lo, hi in chk_code:
            self.assertTrue(_walk_thumb(img, BASE, lo, hi).issubset(executed))


if __name__ == "__main__":
    unittest.main()
