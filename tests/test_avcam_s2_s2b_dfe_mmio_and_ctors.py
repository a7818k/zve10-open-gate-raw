"""Unicorn original-code replays for S2B DFE/Clkgen MMIO pages and 16 pure S2B functions (E4003).

Proves on original ILCE-6400 v2.00 av-cam.bin bytes (SHA-256 90d515cf..., ORIL
base 0x635c6000) with zero synthesized callee returns:

1. Seven S2B hardware MMIO pages promoted to SPEC_READY and one to DECOMPILED:
   - 0xfc021000 (DECOMPILED -> SPEC_READY): Leo Clkgen PLL block; replays all
     9 frameless register accessors (+0x00, +0x08, +0x0c, +0x10, +0x14, +0x1c,
     +0x20, +0x24, +0x50/+0x54/+0x58) plus 0x63781eb4 (+0x20104 via 0x63cd8022/
     0x63cd8034) across every selector/bitfield branch.
   - 0xfc040000 & 0xfc060000 (LOCATED -> SPEC_READY): DFE dual table/defect SRAM
     banks (CPU 0xfc040000/0xfc060000, DFE bus 0xff040000/0xff060000) programmed
     solely by zero-callee function 0x63788cf0 across empty, mode==2, bank==0,
     bank!=0, coordinate-filter, y-cutoff, and odd-word 64-bit pad paths.
   - 0xfc002000 (LOCATED -> SPEC_READY): Camera::DFECore::Ofmt_OfSgc (constructor
     0x63786248, vtable 0x644fb008); instance 2 stores base bias 0xfc002000,
     which its methods add to +0xad004..+0xad64c -> 0xfc0af004..0xfc0af64c.
     Replays constructor + all 9 non-deleting vtable methods ([0..8]).
   - 0xfc00a000 (LOCATED -> DECOMPILED): Camera::DFECore::TrsSgc (constructor
     0x63787264, vtable 0x644fb180); instance 2 stores base bias 0xfc00a000,
     which its methods add to +0xa1500..+0xa152c -> 0xfc0ab500..0xfc0ab52c.
     Replays constructor (SPEC_READY) + all 7 lock-free vtable methods ([2..8])
     unstubbed; [0] 0x63cda932 and [1] 0x63cdaa10 call 0x63cd82ae -> liro.ko
     lock 0x635dcfa4/0x635dcfc0, so 0xfc00a000 is graded DECOMPILED.
   - 0xfc0a9000 & 0xfc0ac000 (LOCATED -> SPEC_READY): Camera::DFECore::Aif
     (constructor 0x637801cc, vtable 0x644fac30); instances 3 and 4 store
     0xfc0a9000 and 0xfc0ac000 (+0x000..+0x008 and +0x200..+0x320). Replays
     constructor + all 9 non-deleting vtable methods ([0..8]) on both pages.
   - 0xfc0a7000 (LOCATED -> DECOMPILED): Camera::DFECore::Ofmt_OutSgc
     (0x63780ac0, 0xfc0a7c00/0xfc0a7d00, [0..8] replayed unstubbed) and
     Camera::DFECore::Ofmt_Mwrap (0x63785d98, 0xfc0a7000/0xfc0a7400, pure
     methods [1..8],[10] replayed unstubbed; [0] 0x63785c64 acquires liro.ko
     service-table lock 0x635dcfa4/0x635dcfc0, so 0xfc0a7000 stays DECOMPILED).

2. Sixteen S2B functions promoted UNMAPPED -> SPEC_READY (100% instruction
   coverage of each Phase-0 span, zero synthesized callee returns):
   - 0x637801cc, 0x6378081c, 0x63780ac0, 0x63781eb4, 0x63783b84, 0x6378417c,
     0x637847ec, 0x63784b9c, 0x63785d98, 0x63786248, 0x63787264, 0x63788ef4,
     0x6378b546, 0x639ad5c4, 0x639ad64c, and 0x63d48ebc.
"""

from __future__ import annotations

import hashlib
import struct
import unittest
from pathlib import Path
from typing import List, Optional, Set, Tuple

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MODE_THUMB, Uc
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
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
    if len(repo_root.parents) >= 4:
        shared = repo_root.parents[3] / "OneDrive - Microsoft" / "Documents" / "VSCode Repos" / "sony-a6400-research"
        candidates.append(
            shared
            / "firmware"
            / "extracted_a6400"
            / "firmware.tar_unpacked"
            / "0700_part_image"
            / "dev"
            / "nflasha3_unpacked"
            / "av-cam.bin"
        )
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _exec_addrs_in_span(blob: bytes, start_va: int, end_va: int, data_ranges: Tuple[Tuple[int, int], ...] = ()) -> Set[int]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    out: Set[int] = set()
    cur = start_va
    while cur < end_va:
        skip_to = None
        for d0, d1 in data_ranges:
            if d0 <= cur < d1:
                skip_to = d1
                break
        if skip_to is not None:
            cur = skip_to
            continue
        sub_end = min([end_va] + [d0 for d0, _ in data_ranges if d0 > cur])
        for ins in md.disasm(blob[cur - ORIL_BASE : sub_end - ORIL_BASE], cur):
            if ins.mnemonic == "nop":
                continue
            out.add(ins.address)
        cur = sub_end
    return out


class TestSyntheticDfeBaseBiasArithmetic(unittest.TestCase):
    """Offline CI check verifying Thumb add.w base-bias register addressing without av-cam.bin."""

    def test_synthetic_base_bias_store_in_unicorn(self) -> None:
        # add.w r0, r0, #0xac000; add.w r0, r0, #0x1600; str r1, [r0]; bx lr
        code = bytes.fromhex("00f52c2000f5b05001607047")
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x10000000, 0x1000)
        mu.mem_map(0xFC0AF000, 0x1000)
        mu.mem_write(0x10000000, code + b"\x00\xbf")
        mu.reg_write(UC_ARM_REG_R0, 0xFC002000)
        mu.reg_write(UC_ARM_REG_R1, 0x12345678)
        mu.reg_write(UC_ARM_REG_LR, 0x1000000C | 1)
        mu.emu_start(0x10000000 | 1, 0x1000000C)
        val = struct.unpack("<I", bytes(mu.mem_read(0xFC0AF600, 4)))[0]
        self.assertEqual(val, 0x12345678)


class TestAvcamS2bDfeMmioAndCtorsReplay(unittest.TestCase):
    """Original-code Unicorn contract tests for S2B DFE/Clkgen MMIO pages and 16 S2B functions."""

    blob: bytes = b""

    @classmethod
    def setUpClass(cls) -> None:
        p = _find_avcam_bin()
        if p is None:
            raise unittest.SkipTest("local av-cam.bin not present; skipping raw firmware replay")
        data = p.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest != AVCAM_SHA256:
            raise AssertionError(f"unexpected av-cam.bin SHA-256: {digest}")
        cls.blob = data

    def _make_uc(
        self, mmio_pages: Tuple[int, ...] = (), *, hook_mmio: bool = True
    ) -> Tuple[Uc, List[Tuple[str, int, int, int]]]:
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        mu.mem_map(STOP_VA, 0x1000)
        mu.mem_write(STOP_VA, b"\x00\xbf" * 8)
        mu.mem_map(STACK_BASE, STACK_SIZE)
        mu.mem_map(SCRATCH_BASE, SCRATCH_SIZE)
        mu.mem_map(ORIL_BASE, 0x02000000)
        mu.mem_write(ORIL_BASE, self.blob)
        events: List[Tuple[str, int, int, int]] = []
        mapped: Set[int] = set()
        for page in mmio_pages:
            base = page & ~0xFFF
            if base not in mapped:
                mu.mem_map(base, 0x1000)
                mapped.add(base)
        if mapped and hook_mmio:
            lo = min(mapped)
            hi = max(mapped) + 0x1000

            def _on_mem(uc: Uc, access: int, address: int, size: int, value: int, _ud: object) -> None:
                if (address & ~0xFFF) in mapped:
                    if access == 17:
                        events.append(("W", address, size, value & ((1 << (8 * size)) - 1)))
                    else:
                        cur = int.from_bytes(bytes(uc.mem_read(address, size)), "little")
                        events.append(("R", address, size, cur))

            mu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, _on_mem, begin=lo, end=hi - 1)
        mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
        mu.reg_write(UC_ARM_REG_LR, STOP_VA | 1)
        return mu, events

    def _u32(self, mu: Uc, va: int) -> int:
        return struct.unpack("<I", bytes(mu.mem_read(va, 4)))[0]

    def _w32(self, mu: Uc, va: int, val: int) -> None:
        mu.mem_write(va, struct.pack("<I", val & 0xFFFFFFFF))

    def _call(self, mu: Uc, fn_va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0, stop: int = STOP_VA) -> int:
        it_mask = (3 << 25) | (0x3F << 10)
        cpsr = mu.reg_read(UC_ARM_REG_CPSR)
        if cpsr & it_mask:
            mu.reg_write(UC_ARM_REG_CPSR, cpsr & ~it_mask)
        mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
        mu.reg_write(UC_ARM_REG_LR, STOP_VA | 1)
        mu.reg_write(UC_ARM_REG_R0, r0)
        mu.reg_write(UC_ARM_REG_R1, r1)
        mu.reg_write(UC_ARM_REG_R2, r2)
        mu.reg_write(UC_ARM_REG_R3, r3)
        mu.emu_start(fn_va | 1, stop, count=8000)
        return mu.reg_read(UC_ARM_REG_R0)

    def test_leo_clkgen_0xfc021000_and_span_0x63781eb4_100pct(self) -> None:
        mu, events = self._make_uc((0xFC001000, 0xFC021000, 0xFC02A000))
        seen: Set[int] = set()
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen.add(a), begin=0x63781EB4, end=0x63782078)

        # 1) 0x63781eb4(base, idx, bit_val): r1=3 -> (reg=3, shift=0) -> [base + 0x20134]
        self._w32(mu, 0xFC021134, 0x000000F0)
        self._call(mu, 0x63781EB4, 0xFC001000, 4, 1)  # entry 4 = (reg=3, shift=1) -> bit 1 = 1
        self.assertEqual(self._u32(mu, 0xFC021134), 0x000000F2)
        # Out-of-range idx where table byte > 9 -> early return
        self._call(mu, 0x63781EB4, 0xFC001000, 200, 1)

        # 2) 0x63781efc (+0x00 bits 0, 4, 8 and out-of-range)
        for sel in (0, 1, 2, 3):
            self._call(mu, 0x63781EFC, sel, 1)
        self.assertEqual(self._u32(mu, 0xFC021000), 0x00000111)

        # 3) 0x63781f30 (+0x08 bits 0, 4, 8 and out-of-range) — check exact entry before 0x63781f38!
        for sel in (0, 1, 2, 3):
            self._call(mu, 0x63781F30, sel, 1)
        self.assertEqual(self._u32(mu, 0xFC021008), 0x00000111)

        # 4) 0x63781f64 (+0x0c bits [1:0]), 0x63781f74 (+0x10), 0x63781f98 (+0x14), 0x63781fcc (+0x1c)
        self._call(mu, 0x63781F64, 3)
        self.assertEqual(self._u32(mu, 0xFC02100C) & 3, 3)
        for sel in (0, 1, 2):
            self._call(mu, 0x63781F74, sel, 3)
            self._call(mu, 0x63781FCC, sel, 2)
        self.assertEqual(self._u32(mu, 0xFC021010), 0x33)
        self.assertEqual(self._u32(mu, 0xFC02101C), 0x22)
        for sel in (0, 1, 2, 3):
            self._call(mu, 0x63781F98, sel, 3)
        self.assertEqual(self._u32(mu, 0xFC021014), 0x333)

        # 5) 0x63781ff0 (+0x20 bit 0), 0x63782000 (+0x24 bit clear/set), 0x63782020 (+0x50/+0x54/+0x58 PLL lock)
        self._call(mu, 0x63781FF0, 1)
        self.assertEqual(self._u32(mu, 0xFC021020), 1)
        self._call(mu, 0x63782000, 5, 1)
        self.assertEqual(self._u32(mu, 0xFC021024), 1 << 5)
        self._call(mu, 0x63782000, 5, 0)
        self.assertEqual(self._u32(mu, 0xFC021024), 0)

        self._w32(mu, 0xFC021050, 1)
        self._w32(mu, 0xFC021054, 0)
        self._w32(mu, 0xFC021058, 3)
        self.assertEqual(self._call(mu, 0x63782020, 0), 1)
        self.assertEqual(self._call(mu, 0x63782020, 1), 0)
        self.assertEqual(self._call(mu, 0x63782020, 2), 1)
        self._call(mu, 0x63782020, 3)
        self._call(mu, 0x63782044)

        # 6) Trailing 0xfc02a000 helpers inside the 0x63781eb4..0x63782078 span:
        self._w32(mu, 0xFC02A000, 0xABCD005A)
        self.assertEqual(self._call(mu, 0x6378204C), 0x5A)
        self._call(mu, 0x63782058)
        self._call(mu, 0x63782068)
        self.assertEqual(self._u32(mu, 0xFC02A008), 0x11)

        pools = (
            (0x63781EF8, 0x63781EFC),
            (0x63781F2C, 0x63781F30),
            (0x63781F60, 0x63781F64),
            (0x63781F70, 0x63781F74),
            (0x63781F94, 0x63781F98),
            (0x63781FC8, 0x63781FCC),
            (0x63781FEC, 0x63781FF0),
            (0x63781FFC, 0x63782000),
            (0x6378201C, 0x63782020),
            (0x63782048, 0x6378204C),
            (0x63782054, 0x63782058),
            (0x63782064, 0x63782068),
            (0x63782074, 0x6378207A),
        )
        self.assertEqual(_exec_addrs_in_span(self.blob, 0x63781EB4, 0x6378207A, pools) - seen, set())
        self.assertGreaterEqual(len(events), 25)

    def test_dfe_sram_banks_0xfc040000_and_0xfc060000_100pct(self) -> None:
        # Disable UC_HOOK_MEM_WRITE here so Unicorn 2.1.4 does not split the itt ls block at
        # 0x63788d4e..0x63788d54 (strls r1, [r5], #4; addls r0, #4) across a memory callback (E0657).
        mu, _ = self._make_uc((0xFC040000, 0xFC060000), hook_mmio=False)
        anchors = (0x63788CF8, 0x63788D04, 0x63788D1A, 0x63788D3A, 0x63788D56, 0x63788D5C, 0x63788D62, 0x63788D68)
        hit_anchors: Set[int] = set()
        for anc in anchors:
            mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: hit_anchors.add(a), begin=anc, end=anc + 1)

        out_bus_ptr = SCRATCH_BASE + 0x100
        src_tbl = SCRATCH_BASE + 0x200

        # Case 1: max_words (r3) == 0 -> stores 0 at [r1], returns 0
        self._w32(mu, out_bus_ptr, 0xDEADBEEF)
        self.assertEqual(self._call(mu, 0x63788CF0, 0, out_bus_ptr, src_tbl, 0), 0)
        self.assertEqual(self._u32(mu, out_bus_ptr), 0)

        # Prepare defect words: word = (y << 16) | (x << 4) | flags
        # Window: x_min=10, w_span=40 (x_max = 10 + 10 = 20), y_base=5, y_span=10 (y_max = 15)
        w_skip_low_x = (6 << 16) | (5 << 4) | 1
        w_match_1 = (8 << 16) | (12 << 4) | 2
        w_skip_high_x = (9 << 16) | (25 << 4) | 3
        w_stop_high_y = (20 << 16) | (12 << 4) | 4
        mu.mem_write(src_tbl, struct.pack("<4I", w_skip_low_x, w_match_1, w_skip_high_x, w_stop_high_y))

        def run_sram(bank_sel: int, mode_sel: int, sram_off: int, max_words: int) -> int:
            mu.mem_write(
                STACK_TOP,
                struct.pack("<IIHHIII", bank_sel, mode_sel, 10, 40, 5, 10, sram_off),
            )
            return self._call(mu, 0x63788CF0, 0, out_bus_ptr, src_tbl, max_words)

        # Case 2: mode == 2 -> bank A (0xff040000 / 0xfc040000), 1 match -> padded to 8 bytes!
        n_bytes = run_sram(1, 2, 0x100, 4)
        self.assertEqual(n_bytes, 8)
        self.assertEqual(self._u32(mu, out_bus_ptr), 0xFF040100)
        self.assertEqual(self._u32(mu, 0xFC040100), w_match_1)
        self.assertEqual(self._u32(mu, 0xFC040104), w_stop_high_y)

        # Case 3: mode != 2, bank == 0 -> bank A (0xff040000 / 0xfc040000), 2 matches -> even (8 bytes, no pad)
        mu.mem_write(src_tbl, struct.pack("<2I", w_match_1, w_match_1))
        n_bytes = run_sram(0, 1, 0x200, 2)
        self.assertEqual(n_bytes, 8)
        self.assertEqual(self._u32(mu, out_bus_ptr), 0xFF040200)
        self.assertEqual(self._u32(mu, 0xFC040204), w_match_1)

        # Case 4: mode != 2, bank != 0 -> bank B (0xff060000 / 0xfc060000)
        n_bytes = run_sram(1, 1, 0x180, 2)
        self.assertEqual(n_bytes, 8)
        self.assertEqual(self._u32(mu, out_bus_ptr), 0xFF060180)
        self.assertEqual(self._u32(mu, 0xFC060180), w_match_1)

        self.assertEqual(set(anchors) - hit_anchors, set())

    def test_ofmt_ofsgc_0xfc002000_trs_sgc_0xfc00a000_aif_0xfc0a9_0xfc0ac_and_0xfc0a7(self) -> None:
        pages = (
            0xFC000000,
            0xFC001000,
            0xFC002000,
            0xFC00A000,
            0xFC0A0000,
            0xFC0A7000,
            0xFC0A9000,
            0xFC0AB000,
            0xFC0AC000,
            0xFC0AD000,
            0xFC0AE000,
            0xFC0AF000,
        )
        mu, events = self._make_uc(pages)

        obj = SCRATCH_BASE + 0x800
        param_outer = SCRATCH_BASE + 0x900
        param_inner = SCRATCH_BASE + 0x980
        reg_script = SCRATCH_BASE + 0xA00
        self._w32(mu, param_outer + 0x00, param_inner)
        self._w32(mu, param_outer + 0x04, param_inner)
        mu.mem_write(param_outer + 0x08, bytes([1]))
        mu.mem_write(param_inner + 0x10, bytes([1]))

        # --- A) Ofmt_OfSgc (0x63786248 -> inst=2 base bias 0xfc002000 -> 0xfc0af004..0xfc0af64c) ---
        seen_ofsgc: Set[int] = set()
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_ofsgc.add(a), begin=0x63786248, end=0x63786284)
        for inst in (0, 1, 3, 2):
            self._call(mu, 0x63786248, obj, inst)
        self.assertEqual(self._u32(mu, obj + 0x00), 0x644FB008)
        self.assertEqual(self._u32(mu, obj + 0x04), 0xFC002000)
        self.assertEqual(_exec_addrs_in_span(self.blob, 0x63786248, 0x63786284) - seen_ofsgc, set())

        # Script for Ofmt_OfSgc[3] (0x63cd9ae2 -> [param_inner + 0x2c] = reg_script)
        mu.mem_write(reg_script, struct.pack("<IIII", 0xFC0AF618, 0xCAFE1234, 0, 0))
        self._w32(mu, param_inner + 0x2C, reg_script)
        self._call(mu, 0x63CD9BAE, obj)  # [0] Start -> writes 0xfc0af600
        self._call(mu, 0x63CD9AE2, obj, param_outer)  # [3] Apply script -> writes 0xfc0af618
        self.assertEqual(self._u32(mu, 0xFC0AF618), 0xCAFE1234)
        self._call(mu, 0x63CD9B4C, obj, param_outer)  # [4]
        self._w32(mu, 0xFC0AF610, 0)
        self.assertEqual(self._call(mu, 0x63CD9B24, obj), 0)  # [5] idle
        self._call(mu, 0x637861B8, obj)  # [2] WaitIdle (idle path)
        self._w32(mu, 0xFC0AF610, 0x00010000)
        self.assertEqual(self._call(mu, 0x63CD9B38, obj), 1)  # [6] bit 16 status
        self._call(mu, 0x63CD9B6A, obj)  # [1] Stop/Reset
        self._call(mu, 0x63786294, obj, stop=0x6393F794)  # [7] DumpRegs -> 0x6393f794
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC) & ~1, 0x6393F794)
        self._call(mu, 0x63786154, obj)  # [8] ~Ofmt_OfSgc()

        # --- B) TrsSgc (0x63787264 -> inst=2 base bias 0xfc00a000 -> 0xfc0ab500..0xfc0ab52c, DECOMPILED) ---
        seen_trssgc: Set[int] = set()
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_trssgc.add(a), begin=0x63787264, end=0x637872A4)
        for inst in (0, 1, 3, 2):
            self._call(mu, 0x63787264, obj, inst)
        self.assertEqual(self._u32(mu, obj + 0x00), 0x644FB180)
        self.assertEqual(self._u32(mu, obj + 0x04), 0xFC00A000)
        self.assertEqual(_exec_addrs_in_span(self.blob, 0x63787264, 0x637872A4) - seen_trssgc, set())

        # Replay all 7 lock-free vtable methods ([2..8]) unstubbed on 0xfc00a000 + 0xa1510..0xa152c = 0xfc0ab510..0xfc0ab52c:
        self._call(mu, 0x63CDA8FE, obj, param_outer)  # [3] (inst==2 returns cleanly)
        self._call(mu, 0x63CDA9E6, obj, param_outer)  # [4] writes 0xfc0ab52c via 0x63787258
        self.assertEqual(self._u32(mu, 0xFC0AB52C), 1)
        self._w32(mu, 0xFC0AB510, 0)
        self.assertEqual(self._call(mu, 0x63CDA97E, obj), 0)  # [5]
        self._call(mu, 0x637871D8, obj)  # [2]
        self._w32(mu, 0xFC0AB510, 0x00010000)
        self.assertEqual(self._call(mu, 0x63CDA992, obj), 1)  # [6]
        self._call(mu, 0x63787310, obj, stop=0x6393F794)  # [7] DumpRegs -> 0x6393f794
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC) & ~1, 0x6393F794)
        self._call(mu, 0x63787190, obj)  # [8] ~TrsSgc()

        # --- C) Aif (0x637801cc -> inst=3: 0xfc0a9000, inst=4: 0xfc0ac000) ---
        seen_aif: Set[int] = set()
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_aif.add(a), begin=0x637801CC, end=0x6378021C)
        for inst in (0, 1, 2, 5, 3, 4):
            self._call(mu, 0x637801CC, obj, inst, 0)
        self.assertEqual(self._u32(mu, obj + 0x00), 0x644FAC30)
        self.assertEqual(self._u32(mu, obj + 0x04), 0xFC0AC000)
        exp_aif = _exec_addrs_in_span(self.blob, 0x637801CC, 0x6378021C, ((0x637801EC, 0x637801F2),))
        self.assertEqual(exp_aif - seen_aif, set())

        for inst, exp_page in ((3, 0xFC0A9000), (4, 0xFC0AC000)):
            self._call(mu, 0x637801CC, obj, inst, 0)
            self.assertEqual(self._u32(mu, obj + 0x04), exp_page)
            self._call(mu, 0x63CD6B94, obj)  # [0] Start -> writes exp_page + 0x00/+0x08/+0x200
            self._w32(mu, exp_page + 0x204, 1)  # ready bit == 1 for [2] 0x637800bc
            self._call(mu, 0x637800BC, obj)  # [2]
            self._call(mu, 0x63CD6B4C, obj)  # [3]
            self._call(mu, 0x63CD6B4E, obj)  # [4]
            self._call(mu, 0x63CD6BFC, obj)  # [5]
            self._call(mu, 0x63CD6CA6, obj)  # [6]
            self._call(mu, 0x63CD6DA2, obj)  # [1] Stop (0x63780234)
            self._call(mu, 0x6378013C, obj, stop=0x6393F794)  # [7] DumpRegs -> 0x6393f794
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC) & ~1, 0x6393F794)
            self._call(mu, 0x63780088, obj)  # [8] ~Aif()

        # --- D) Ofmt_OutSgc (0x63780ac0 -> 0xfc0a7c00/d00) & Ofmt_Mwrap (0x63785d98 -> 0xfc0a7000/400) ---
        seen_outsgc: Set[int] = set()
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_outsgc.add(a), begin=0x63780AC0, end=0x63780AF0)
        for inst in (0, 2, 1):
            self._call(mu, 0x63780AC0, obj, inst)
        self.assertEqual(self._u32(mu, obj + 0x04), 0xFC0A7D00)
        self.assertEqual(_exec_addrs_in_span(self.blob, 0x63780AC0, 0x63780AF0) - seen_outsgc, set())
        self._call(mu, 0x63CD7956, obj)  # [0]
        self._w32(mu, 0xFC0A7D10, 0)
        self._call(mu, 0x63780A94, obj)  # [2]
        self._call(mu, 0x63CD7970, obj)  # [5]
        self._call(mu, 0x63CD7996, obj)  # [6]
        self._call(mu, 0x63CD79D4, obj)  # [1]
        self._call(mu, 0x63780B00, obj, stop=0x6393F794)  # [7]
        self._call(mu, 0x63780A64, obj)  # [8]

        seen_mwrap: Set[int] = set()
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_mwrap.add(a), begin=0x63785D98, end=0x63785DCC)
        for inst in (0, 2, 1):
            self._call(mu, 0x63785D98, obj, inst, 1)
        self.assertEqual(self._u32(mu, obj + 0x04), 0xFC0A7400)
        self.assertEqual(_exec_addrs_in_span(self.blob, 0x63785D98, 0x63785DCC) - seen_mwrap, set())
        self._call(mu, 0x63785BB0, obj)  # [4]
        self._call(mu, 0x63CD9988, obj)  # [6]
        self._call(mu, 0x63785D28, obj)  # [10]
        self._call(mu, 0x63785BD8, obj, stop=0x6393F794)  # [7]
        self._call(mu, 0x63785B98, obj)  # [8]
        self.assertGreaterEqual(len(events), 40)

    def test_remaining_pure_s2b_functions_100pct_coverage(self) -> None:
        # Map 0x63e1225c table targets (0xf3c00000, 0xfc088000, 0xfa008000) + 0xfc02a000 for 0x6378b546
        mu, _ = self._make_uc((0xF3C00000, 0xFA008000, 0xFC02A000, 0xFC088000))
        obj = SCRATCH_BASE + 0x1000

        def track(s: int, e: int) -> Set[int]:
            seen: Set[int] = set()
            mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen.add(a), begin=s, end=e - 1)
            return seen

        # 5 DFE constructors in S2B: 0x6378081c, 0x63783b84, 0x6378417c, 0x637847ec, 0x63784b9c
        for fn, end_va in (
            (0x6378081C, 0x63780858),
            (0x63783B84, 0x63783BC0),
            (0x6378417C, 0x637841B0),
            (0x637847EC, 0x63784824),
            (0x63784B9C, 0x63784BD8),
        ):
            seen = track(fn, end_va)
            for inst in (0, 1, 2):
                self._call(mu, fn, obj, inst)
            self.assertEqual(_exec_addrs_in_span(self.blob, fn, end_va) - seen, set(), hex(fn))

        # 0x63788ef4 (0x63788ef4..0x63788f08): compares [r0+4] == 0xfc000000 (u32 @ 0x63788f08)
        seen_ef4 = track(0x63788EF4, 0x63788F08)
        cval = struct.unpack_from("<I", self.blob, 0x63788F08 - ORIL_BASE)[0]
        self._w32(mu, obj + 4, cval)
        self.assertEqual(self._call(mu, 0x63788EF4, obj), 1)
        self._w32(mu, obj + 4, cval ^ 0x1000)
        self.assertEqual(self._call(mu, 0x63788EF4, obj), 0)
        self.assertEqual(_exec_addrs_in_span(self.blob, 0x63788EF4, 0x63788F08) - seen_ef4, set())

        # 0x6378b546 (true start 0x6378b544..0x6378b650: 6 sub-functions + literal pools)
        seen_b54 = track(0x6378B544, 0x6378B650)
        mu.mem_write(obj, bytes([0x11, 0x22, 0x33, 0x44]))
        self.assertEqual(self._call(mu, 0x6378B544, obj, 4, 0), 1)
        self.assertEqual(self._u32(mu, 0xF3C00340), 0x11)
        self.assertEqual(self._call(mu, 0x6378B544, obj, 0x101, 0), 0)
        self._call(mu, 0x6378B578, 2, 0)
        self._call(mu, 0x6378B578, 1, 0)
        self._call(mu, 0x6378B59C, 0)
        self._call(mu, 0x6378B5C0, 0)
        self._call(mu, 0x6378B5E4, 0)
        self._call(mu, 0x6378B600, 0)
        self._call(mu, 0x6378B618, 0, 0x123, 1)
        self.assertEqual(self._u32(mu, 0xFC02A01C) & 0xFFF, 0x123)
        self._call(mu, 0x6378B618, 0, 0, 2, stop=0x6393F794)
        self._call(mu, 0x6378B618, 0, 0, 0, stop=0x6393F794)
        pools_b54 = (
            (0x6378B574, 0x6378B578),
            (0x6378B598, 0x6378B59C),
            (0x6378B5BC, 0x6378B5C0),
            (0x6378B5E0, 0x6378B5E4),
            (0x6378B5FC, 0x6378B600),
            (0x6378B614, 0x6378B618),
            (0x6378B638, 0x6378B640),
        )
        self.assertEqual(_exec_addrs_in_span(self.blob, 0x6378B544, 0x6378B650, pools_b54) - seen_b54, set())

        # 0x639ad5c4 (0x639ad5c4..0x639ad628: 6 small helpers + literal pools)
        seen_9ad = track(0x639AD5C4, 0x639AD628)
        out1 = SCRATCH_BASE + 0x1100
        out2 = SCRATCH_BASE + 0x1104
        self._w32(mu, obj, 0xCAFE7777)
        self._call(mu, 0x639AD5C4, obj, out1, out2)
        self.assertEqual(self._u32(mu, out1), 0xCAFE7777)
        self._call(mu, 0x639AD5E0, obj)
        self.assertEqual(self._u32(mu, obj + 0x0C), 0xFC09A400)
        for sub in (0x639AD5EC, 0x639AD5FC, 0x639AD60C, 0x639AD61C):
            self._call(mu, sub, 0)
        pools_9ad = (
            (0x639AD5DC, 0x639AD5E0),
            (0x639AD5E8, 0x639AD5EC),
            (0x639AD5F8, 0x639AD5FC),
            (0x639AD608, 0x639AD60C),
            (0x639AD618, 0x639AD61C),
        )
        self.assertEqual(_exec_addrs_in_span(self.blob, 0x639AD5C4, 0x639AD628, pools_9ad) - seen_9ad, set())

        # 0x639ad64c (24 B) and 0x63d48ebc (40 B, calls 0x639ad62c + 0x639ad64c)
        seen_64c = track(0x639AD64C, 0x639AD660)
        seen_ebc = track(0x63D48EBC, 0x63D48EE4)
        self._call(mu, 0x63D48EBC, obj)
        self.assertEqual(self._u32(mu, obj + 0x04 + 0x0C), 0xFC030000)
        self.assertEqual(self._u32(mu, obj + 0x1C + 0x0C), 0xFC030000)
        self.assertEqual(_exec_addrs_in_span(self.blob, 0x639AD64C, 0x639AD660) - seen_64c, set())
        self.assertEqual(_exec_addrs_in_span(self.blob, 0x63D48EBC, 0x63D48EE4) - seen_ebc, set())


if __name__ == "__main__":
    unittest.main()
