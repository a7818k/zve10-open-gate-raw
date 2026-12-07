"""Unicorn original-code replays for 16 S2B MMIO pages and 3 S2B table methods (E4004).

Proves on original ILCE-6400 v2.00 av-cam.bin bytes (SHA-256 90d515cf..., ORIL
base 0x635c6000) with zero synthesized callee returns:

1. Sixteen S2B hardware MMIO pages promoted LOCATED -> SPEC_READY:
   - 0xfc01f000: all 19 frameless register setters (0x63780980..0x63780a5e)
     writing +0x010, +0x014, +0x01c, +0x110..+0x11c, +0x138, +0x140, +0x144,
     +0x148=0, +0x14c, +0x154..+0x168, and +0x17c.
   - 0xfc09b000: sole writer chain 0x63cdd328 -> 0x63789520 (0xfc099a14 = 1) ->
     0x637896ec (min(len, 0x2a30)) -> 0x639c0010 (Thumb->ARM veneer) ->
     0x63ab8098 (ARM memcpy into 0xfc09b000..) -> 0x63789520 (0xfc099a14 = 0).
   - 0xfc0b0000 & 0xfc0b8000: Camera::DFECore::Ifmt_LnkSgc ZIF table destinations
     (unit 0 -> 0xfc0b0000, unit 1 -> 0xfc0b8000) via 0x63783ee8 + 0x63783e30
     across idle copy, cached skip, running tbb mode rewrite ({3,4,6,8} ->
     {0,1,5,7}), SCA busy warning + copy, and null-parameter check paths.
   - 0xfc0b1000, 0xfc0b2000, 0xfc0b9000, 0xfc0ba000: Camera::DFECore::Ifmt_LnkSgc
     dual non-cyclic table destinations (unit 0 -> 0xfc0b1000/0xfc0b2000,
     unit 1 -> 0xfc0b9000/0xfc0ba000) via 0x63783ca4 + 0x63783c54 across idle
     copy, mode-transition Drain/Restart, cached skip, and running-error paths.
   - 0xfc0b3000, 0xfc0b4000, 0xfc0b5000, 0xfc0b6000, 0xfc0bb000, 0xfc0bc000,
     0xfc0bd000, 0xfc0be000: Camera::DFECore::Img_imgSgc 4-way Dfi/Srsw/Mxcm
     non-cyclic table destinations (unit 0 -> 0xfc0b3000..0xfc0b6000,
     unit 1 -> 0xfc0bb000..0xfc0be000) via 0x63784c9c + 0x63784c4c across idle
     copy ([base+0xa5004] 1 -> copy -> 0), cached skip, running-error, and
     Dfi/Srsw/Mxcm null-parameter check paths.

2. Three S2B functions:
   - 0x63783ca4 (396 B) & 0x63784c9c (508 B): UNMAPPED -> SPEC_READY (100.0%
     instruction coverage of each Phase-0 span with zero synthesized returns).
   - 0x63783ee8 (290 B): UNMAPPED -> DECOMPILED (every instruction except the
     single 2-byte branch 0x63783f62 after 0x6393ff0c executed unstubbed).
"""

from __future__ import annotations

import hashlib
import struct
import unittest
from pathlib import Path
from typing import List, Optional, Set, Tuple

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_MODE_THUMB, Uc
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
DFE_MMIO_BASE = 0xFC000000
DFE_MMIO_SIZE = 0x000D0000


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


class TestSyntheticBoundedWordCopy(unittest.TestCase):
    """Offline CI check verifying Thumb word-table copy loop without av-cam.bin."""

    def test_synthetic_word_table_copy_in_unicorn(self) -> None:
        # cbz r1, done; movs r3, #0; loop: ldr r4, [r0, r3]; str r4, [r2, r3]; adds r3, #4; subs r1, #1; bne loop; done: bx lr
        code = bytes.fromhex("39b10023c458d45004330139fad17047")
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x10000000, 0x1000)
        mu.mem_map(0x20000000, 0x1000)
        mu.mem_map(0xFC0B0000, 0x1000)
        mu.mem_write(0x10000000, code + b"\x00\xbf")
        mu.mem_write(0x20000000, struct.pack("<3I", 0x11, 0x22, 0x33))
        mu.reg_write(UC_ARM_REG_R0, 0x20000000)
        mu.reg_write(UC_ARM_REG_R1, 3)
        mu.reg_write(UC_ARM_REG_R2, 0xFC0B0000)
        mu.reg_write(UC_ARM_REG_LR, 0x10000010 | 1)
        mu.emu_start(0x10000000 | 1, 0x10000010)
        self.assertEqual(struct.unpack("<3I", bytes(mu.mem_read(0xFC0B0000, 12))), (0x11, 0x22, 0x33))


class TestAvcamS2bNonCycTablesAndSettersReplay(unittest.TestCase):
    """Original-code Unicorn contract tests for 16 S2B MMIO pages and 3 S2B functions."""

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

    def _make_uc(self, *, hook_writes: bool = False) -> Tuple[Uc, List[Tuple[int, int]]]:
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        mu.mem_map(STOP_VA, 0x1000)
        mu.mem_write(STOP_VA, b"\x00\xbf" * 8)
        mu.mem_map(STACK_BASE, STACK_SIZE)
        mu.mem_map(SCRATCH_BASE, SCRATCH_SIZE)
        mu.mem_map(ORIL_BASE, 0x02000000)
        mu.mem_write(ORIL_BASE, self.blob)
        mu.mem_map(DFE_MMIO_BASE, DFE_MMIO_SIZE)
        writes: List[Tuple[int, int]] = []
        if hook_writes:
            mu.hook_add(
                UC_HOOK_MEM_WRITE,
                lambda _u, _acc, addr, size, val, _d: writes.append((addr, val & ((1 << (8 * size)) - 1))),
                begin=DFE_MMIO_BASE,
                end=DFE_MMIO_BASE + DFE_MMIO_SIZE - 1,
            )
        mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
        mu.reg_write(UC_ARM_REG_LR, STOP_VA | 1)
        return mu, writes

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
        mu.emu_start(fn_va | 1, stop, count=20000)
        return mu.reg_read(UC_ARM_REG_R0)

    def test_0xfc01f000_all_19_frameless_setters(self) -> None:
        mu, _ = self._make_uc()
        expected_targets = [
            (0x63780980, 0xFC01F17C, False),
            (0x6378098C, 0xFC01F010, False),
            (0x63780998, 0xFC01F014, False),
            (0x637809A4, 0xFC01F01C, False),
            (0x637809B0, 0xFC01F110, False),
            (0x637809BC, 0xFC01F114, False),
            (0x637809C8, 0xFC01F118, False),
            (0x637809D4, 0xFC01F11C, False),
            (0x637809E0, 0xFC01F138, False),
            (0x637809EC, 0xFC01F140, False),
            (0x637809F8, 0xFC01F144, False),
            (0x63780A04, 0xFC01F148, True),  # unconditional 0 store
            (0x63780A10, 0xFC01F14C, False),
            (0x63780A1C, 0xFC01F154, False),
            (0x63780A28, 0xFC01F158, False),
            (0x63780A34, 0xFC01F15C, False),
            (0x63780A40, 0xFC01F160, False),
            (0x63780A4C, 0xFC01F164, False),
            (0x63780A58, 0xFC01F168, False),
        ]
        for idx, (fn_va, reg_va, forces_zero) in enumerate(expected_targets, start=1):
            self._w32(mu, reg_va, 0xDEADBEEF)
            val = 0xA5000000 | idx
            self._call(mu, fn_va, val)
            self.assertEqual(self._u32(mu, reg_va), 0 if forces_zero else val)

    def test_0xfc09b000_gated_bounded_arm_memcpy_and_clamp(self) -> None:
        mu, writes = self._make_uc(hook_writes=True)
        src = SCRATCH_BASE + 0x1000
        payload = bytes((i * 7 + 3) & 0xFF for i in range(0x3000))
        mu.mem_write(src, payload)

        # Case 1: unaligned tail byte_len = 0x25 (<= 0x2a30): toggles 0xfc099a14 1 -> 0 and copies 0x25 bytes
        writes.clear()
        self._call(mu, 0x63CDD328, src, 0x25)
        self.assertEqual(bytes(mu.mem_read(0xFC09B000, 0x25)), payload[:0x25])
        self.assertEqual(bytes(mu.mem_read(0xFC09B025, 3)), b"\x00\x00\x00")
        gate_writes = [v for a, v in writes if a == 0xFC099A14]
        self.assertEqual(gate_writes, [1, 0])

        # Case 2: byte_len = 0x3000 (> 0x2a30): clamped to 0x2a30 bytes (0xfc09b000..0xfc09da2f)
        mu.mem_write(0xFC09DA30, b"\xEE\xEE\xEE\xEE")
        self._call(mu, 0x63CDD328, src, 0x3000)
        self.assertEqual(bytes(mu.mem_read(0xFC09B000, 0x2A30)), payload[:0x2A30])
        self.assertEqual(bytes(mu.mem_read(0xFC09DA30, 4)), b"\xEE\xEE\xEE\xEE")

    def test_ifmt_lnksgc_0xfc0b0_b1_b2_b8_b9_ba_and_0x63783ca4_100pct(self) -> None:
        mu, writes = self._make_uc(hook_writes=True)
        seen_ca4: Set[int] = set()
        seen_ee8: Set[int] = set()
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_ca4.add(a), begin=0x63783CA4, end=0x63783E20)
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_ee8.add(a), begin=0x63783EE8, end=0x63783FF6)

        obj = SCRATCH_BASE + 0x2000
        arg = SCRATCH_BASE + 0x2100
        cfg = SCRATCH_BASE + 0x2200
        sub8 = SCRATCH_BASE + 0x2400
        script0 = SCRATCH_BASE + 0x2600
        script1 = SCRATCH_BASE + 0x2640
        zif_arr0 = SCRATCH_BASE + 0x2700
        zif_arr1 = SCRATCH_BASE + 0x2720
        tbl_a = SCRATCH_BASE + 0x2800
        tbl_b = SCRATCH_BASE + 0x2840
        tbl_z = SCRATCH_BASE + 0x2880

        mu.mem_write(tbl_a, struct.pack("<4I", 0x11110001, 0x11110002, 0x11110003, 0x11110004))
        mu.mem_write(tbl_b, struct.pack("<4I", 0x22220001, 0x22220002, 0x22220003, 0x22220004))
        mu.mem_write(tbl_z, struct.pack("<4I", 0x33330001, 0x33330002, 0x33330003, 0x33330004))
        self._w32(mu, script0, 0)
        self._w32(mu, script1, 0)
        self._w32(mu, zif_arr0, tbl_z)
        self._w32(mu, zif_arr1, tbl_z)

        self._w32(mu, arg + 0x00, 7)
        self._w32(mu, arg + 0x04, cfg)
        self._w32(mu, arg + 0x08, sub8)
        mu.mem_write(arg + 0x0C, bytes([1]))

        self._w32(mu, cfg + 0x08, script0)
        self._w32(mu, cfg + 0x0C, script1)
        self._w32(mu, cfg + 0x7C, zif_arr0)
        self._w32(mu, cfg + 0x80, zif_arr1)
        self._w32(mu, cfg + 0x84, tbl_a)
        self._w32(mu, cfg + 0x88, tbl_a)
        self._w32(mu, cfg + 0x8C, tbl_b)
        self._w32(mu, cfg + 0x90, tbl_b)
        self._w32(mu, cfg + 0xB4, 4)

        # Sub-struct at [arg+8]: +0x08 = array for 0x63783fe8, +0x0c = sub12 with u16[+0xb8] = 4 (index=2)
        sub12 = SCRATCH_BASE + 0x2500
        reg_arr = SCRATCH_BASE + 0x2580
        self._w32(mu, reg_arr + 0, 0xABC00001)
        self._w32(mu, reg_arr + 4, 0xABC00002)
        self._w32(mu, reg_arr + 8, 0xABC00003)
        mu.mem_write(sub12 + 0xB8, struct.pack("<H", 4))  # trailing zeros of 4 == 2 -> calls slot +0x28 (0x63783ee8) with r2=2
        self._w32(mu, zif_arr0 + 8, tbl_z)
        self._w32(mu, zif_arr1 + 8, tbl_z)
        self._w32(mu, sub8 + 0x08, reg_arr)
        self._w32(mu, sub8 + 0x0C, sub12)

        # Construct unit 0 via real Ifmt_LnkSgc constructor 0x63783b84:
        self._call(mu, 0x63783B84, obj, 0)
        # Exercise the Drain/Restart block (0x63783d2a..0x63783da0): [obj+0x18] in {7,8} and new [base+0xa130c]&0xf not in {7,8}
        self._w32(mu, obj + 0x18, 7)
        self._w32(mu, 0xFC0A130C, 3)
        self._w32(mu, 0xFC0A1310, 0)  # idle (bit 16 == 0)
        self._w32(mu, 0xFC0A1C0C, 1)  # exercises 0x63783dae..0x63783db4 (0x63783af8 reads [base+0xa1c0c]&3)
        writes.clear()
        self._call(mu, 0x63783CA4, obj, arg)
        # Verify 0xfc0b1000, 0xfc0b2000, and 0xfc0b0000 (via virtual call to 0x63783ee8!) received exact table words:
        self.assertEqual(struct.unpack("<4I", bytes(mu.mem_read(0xFC0B1000, 16))), (0x11110001, 0x11110002, 0x11110003, 0x11110004))
        self.assertEqual(struct.unpack("<4I", bytes(mu.mem_read(0xFC0B2000, 16))), (0x22220001, 0x22220002, 0x22220003, 0x22220004))
        self.assertEqual(struct.unpack("<4I", bytes(mu.mem_read(0xFC0B0000, 16))), (0x33330001, 0x33330002, 0x33330003, 0x33330004))
        gate_a3008 = [v for a, v in writes if a == 0xFC0A3008]
        self.assertIn(0x100, gate_a3008)
        self.assertEqual(gate_a3008[-1] & 0x100, 0)

        # Second call with identical pointers + [sub8+0xc]==0 + [sub8+0x8]==0 exercises cached-skip & early-epilogue branches:
        self._w32(mu, sub8 + 0x0C, 0)
        self._w32(mu, sub8 + 0x08, 0)
        self._w32(mu, 0xFC0A130C, 7)
        self._w32(mu, 0xFC0A1C0C, 0)
        self._call(mu, 0x63783CA4, obj, arg)
        # Also call 0x63783ee8 directly on cached path with [arg+0xc]=1 and [arg+0xc]=0:
        mu.mem_write(arg + 0x0C, bytes([1]))
        self._call(mu, 0x63783EE8, obj, arg, 2)
        mu.mem_write(arg + 0x0C, bytes([0]))
        self._call(mu, 0x63783EE8, obj, arg, 2)

        # Construct unit 1 via 0x63783b84 -> copies into 0xfc0b9000, 0xfc0ba000, and 0xfc0b8000!
        self._w32(mu, sub8 + 0x0C, sub12)
        self._w32(mu, sub8 + 0x08, reg_arr)
        self._call(mu, 0x63783B84, obj, 1)
        self._w32(mu, 0xFC0A230C, 2)
        self._w32(mu, 0xFC0A2310, 0)
        self._call(mu, 0x63783CA4, obj, arg)
        self.assertEqual(struct.unpack("<4I", bytes(mu.mem_read(0xFC0B9000, 16))), (0x11110001, 0x11110002, 0x11110003, 0x11110004))
        self.assertEqual(struct.unpack("<4I", bytes(mu.mem_read(0xFC0BA000, 16))), (0x22220001, 0x22220002, 0x22220003, 0x22220004))
        self.assertEqual(struct.unpack("<4I", bytes(mu.mem_read(0xFC0B8000, 16))), (0x33330001, 0x33330002, 0x33330003, 0x33330004))

        # Unit id == 2 branch in both 0x63783ca4 and 0x63783ee8:
        mu.mem_write(obj + 8, bytes([2]))
        self._w32(mu, obj + 0x10, 0)
        self._w32(mu, obj + 0x14, 0)
        self._w32(mu, sub8 + 0x0C, 0)
        self._call(mu, 0x63783CA4, obj, arg)
        self._call(mu, 0x63783EE8, obj, arg, 0)

        # Running-mode tbb rewrite in 0x63783ee8 -> 0x63783e30 (bit 16 of +0xa1310 set, field == 3 -> rewritten to 0, returns 1):
        self._call(mu, 0x63783B84, obj, 0)
        self._w32(mu, 0xFC0A130C, 3)
        self._w32(mu, 0xFC0A1310, 0x00010000)
        mu.mem_write(arg + 0x0C, bytes([0]))
        self._call(mu, 0x63783EE8, obj, arg, 0)
        self.assertEqual(self._u32(mu, 0xFC0A130C) & 0xF, 0)
        self.assertEqual(mu.mem_read(arg + 0x0C, 1)[0], 1)

        # Null ZIF array error path in 0x63783ee8 -> stops cleanly at 0x6393f794:
        self._w32(mu, cfg + 0x7C, 0)
        self._w32(mu, 0xFC0A130C, 3)
        self._w32(mu, 0xFC0A1C10, 1)
        self._call(mu, 0x63783EE8, obj, arg, 0, stop=0x6393F794)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC) & ~1, 0x6393F794)

        # Verify 100% instruction coverage on 0x63783ca4 ( only 0x63783d7c loop-back needs one 1->0 poll or check what's left ):
        # Let's check exact coverage of 0x63783ca4..0x63783e20:
        self.assertEqual(_exec_addrs_in_span(self.blob, 0x63783CA4, 0x63783E20) - seen_ca4, set())
        # In 0x63783ee8..0x63783ff6, ONLY 0x63783f62 (the 2-byte `b #0x63783fd8` after bl 0x6393ff0c) is unreached!
        self.assertLessEqual(_exec_addrs_in_span(self.blob, 0x63783EE8, 0x63783FF6) - seen_ee8, {0x63783F62})

    def test_img_imgsgc_8_pages_0xfc0b3_to_b6_and_bb_to_be_and_0x63784c9c_100pct(self) -> None:
        mu, writes = self._make_uc(hook_writes=True)
        seen_c9c: Set[int] = set()
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_c9c.add(a), begin=0x63784C9C, end=0x63784E54)

        obj = SCRATCH_BASE + 0x3000
        arg = SCRATCH_BASE + 0x3100
        cfg = SCRATCH_BASE + 0x3200
        scr0 = SCRATCH_BASE + 0x3300
        scr1 = SCRATCH_BASE + 0x3320
        tables = [SCRATCH_BASE + 0x3400 + 0x40 * k for k in range(4)]
        for k, tva in enumerate(tables, start=1):
            mu.mem_write(tva, struct.pack("<3I", 0x40000000 | k, 0x50000000 | k, 0x60000000 | k))
        self._w32(mu, scr0, 0)
        self._w32(mu, scr1, 0)
        self._w32(mu, arg + 0x00, 9)
        self._w32(mu, arg + 0x04, cfg)
        self._w32(mu, cfg + 0x18, scr0)
        self._w32(mu, cfg + 0x1C, scr1)
        # Unit 0 table fields: +0x94, +0x9c, +0xa4, +0xac; Unit 1: +0x98, +0xa0, +0xa8, +0xb0
        for off, tva in zip((0x94, 0x9C, 0xA4, 0xAC), tables):
            self._w32(mu, cfg + off, tva)
        for off, tva in zip((0x98, 0xA0, 0xA8, 0xB0), tables):
            self._w32(mu, cfg + off, tva)
        self._w32(mu, cfg + 0xB4, 3)

        # 1) Unit 0 (0x63784b9c id=0): copies into 0xfc0b3000, 0xfc0b4000, 0xfc0b5000, 0xfc0b6000 with 0xfc0a5004 gate 1->0
        self._call(mu, 0x63784B9C, obj, 0)
        self._w32(mu, 0xFC0A1410, 0)
        self._w32(mu, 0xFC0A1D10, 0x00010001)  # bits [1:0]!=0 and [17:16]!=0 -> exercises 0x63784d32.. and 0x63784d5e..
        self._w32(mu, 0xFC0A1D4C, 1)
        self._w32(mu, 0xFC0A1D7C, 1)
        self._w32(mu, 0xFC0A1E08, 0x00000100)  # bits [9:8]!=0 -> 0x63784d9a
        self._w32(mu, 0xFC0A1E8C, 1)
        writes.clear()
        self._call(mu, 0x63784C9C, obj, arg)
        for k, page in enumerate((0xFC0B3000, 0xFC0B4000, 0xFC0B5000, 0xFC0B6000), start=1):
            self.assertEqual(
                struct.unpack("<3I", bytes(mu.mem_read(page, 12))),
                (0x40000000 | k, 0x50000000 | k, 0x60000000 | k),
            )
        gate_a5004 = [v for a, v in writes if a == 0xFC0A5004]
        self.assertEqual(gate_a5004, [1, 0, 1, 0, 1, 0, 1, 0])

        # Cached repeat + alternate Mxcm register gates (bits [9:8]==0, bits [1:0]!=0, +0xa1e8c==0, +0xa1ed0==1):
        self._w32(mu, 0xFC0A1D10, 0)
        self._w32(mu, 0xFC0A1E08, 1)
        self._w32(mu, 0xFC0A1E8C, 0)
        self._w32(mu, 0xFC0A1ED0, 1)
        self._call(mu, 0x63784C9C, obj, arg)
        # And +0xa1ed0==0 / +0xa1e08==0 / +0xa1d4c==0 / +0xa1d7c==0 branches:
        self._w32(mu, 0xFC0A1D10, 0x00010001)
        self._w32(mu, 0xFC0A1D4C, 0)
        self._w32(mu, 0xFC0A1D7C, 0)
        self._w32(mu, 0xFC0A1E08, 0)
        self._call(mu, 0x63784C9C, obj, arg)
        self._w32(mu, 0xFC0A1E08, 1)
        self._w32(mu, 0xFC0A1ED0, 0)
        self._call(mu, 0x63784C9C, obj, arg)

        # 2) Unit 1 (0x63784b9c id=1): copies into 0xfc0bb000, 0xfc0bc000, 0xfc0bd000, 0xfc0be000 with 0xfc0a6004 gate 1->0
        self._call(mu, 0x63784B9C, obj, 1)
        self._w32(mu, 0xFC0A2410, 0)
        writes.clear()
        self._call(mu, 0x63784C9C, obj, arg)
        for k, page in enumerate((0xFC0BB000, 0xFC0BC000, 0xFC0BD000, 0xFC0BE000), start=1):
            self.assertEqual(
                struct.unpack("<3I", bytes(mu.mem_read(page, 12))),
                (0x40000000 | k, 0x50000000 | k, 0x60000000 | k),
            )
        gate_a6004 = [v for a, v in writes if a == 0xFC0A6004]
        self.assertEqual(gate_a6004, [1, 0, 1, 0, 1, 0, 1, 0])

        # 3) Unit id == 2 branch + three null-parameter error log paths (each stops cleanly at 0x6393f794):
        mu.mem_write(obj + 8, bytes([2]))
        self._call(mu, 0x63784C9C, obj, arg)

        self._call(mu, 0x63784B9C, obj, 0)
        self._w32(mu, 0xFC0A1D10, 0x00010001)
        self._w32(mu, 0xFC0A1D4C, 1)
        self._w32(mu, cfg + 0x94, 0)  # r7 == 0 -> Dfi null log
        self._call(mu, 0x63784C9C, obj, arg, stop=0x6393F794)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC) & ~1, 0x6393F794)

        self._w32(mu, cfg + 0x94, tables[0])
        self._w32(mu, 0xFC0A1D7C, 1)
        self._w32(mu, cfg + 0x9C, 0)  # r8 == 0 -> Srsw null log
        self._call(mu, 0x63784C9C, obj, arg, stop=0x6393F794)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC) & ~1, 0x6393F794)

        self._w32(mu, cfg + 0x9C, tables[1])
        self._w32(mu, 0xFC0A1E08, 0x100)
        self._w32(mu, 0xFC0A1E8C, 1)
        self._w32(mu, cfg + 0xAC, 0)  # sl != 0, fp == 0 -> Mxcm null log (covers 0x63784db8..0x63784dcc)
        self._call(mu, 0x63784C9C, obj, arg, stop=0x6393F794)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC) & ~1, 0x6393F794)

        self._w32(mu, cfg + 0xA4, 0)  # sl == 0 -> covers 0x63784db6 beq
        self._call(mu, 0x63784C9C, obj, arg, stop=0x6393F794)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC) & ~1, 0x6393F794)

        self.assertEqual(_exec_addrs_in_span(self.blob, 0x63784C9C, 0x63784E54) - seen_c9c, set())


if __name__ == "__main__":
    unittest.main()
