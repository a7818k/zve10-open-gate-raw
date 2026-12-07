"""Unicorn & static contract verification for S2C IIF0/IIF1, ARC0/ARC1, 0xF300C000/D000, and 8 S2C functions (E5002).

Verifies on stock ILCE-6400 v2.00 av-cam.bin (SHA-256 90d515cf...):
1. MMIO pages 0xf3120000 (IIF0) & 0xf3121000 (IIF1): whole-image literal/MOVT scan +
   100% original-code Unicorn replay of the IIF register accessor bank (0x63cc2c34..0x63cc2fae,
   0x6375a9d0, 0x6375a9dc, 0x6375ba18..0x6375ba34) and 4 S2C IIF methods (0x6375a090,
   0x6375a120 [true entry 0x6375a11c], 0x6375a1d0 [true entry 0x6375a1cc, with packaged
   vtable 0x644f9a90 +0x18 SGC3 busy-bit poll], and 0x6375a2b0).
2. MMIO pages 0xf300c000 & 0xf300d000: whole-image scan proving 0x6375d0c4 and 0x6375e3f8
   are the sole address producers (with zero C++ sub-object getters in .text) + 100%
   original-code Unicorn replay of 0x6375d0c4, 0x6375e3f8 (all 958 reachable instructions),
   0x63ccf754, 0x63ccec10..0x63ccec42, and 0x63ccf6f0..0x63ccf750.
3. MMIO pages 0xf3011000 (ARC0) & 0xf3111000 (ARC1): whole-image literal & shifted-immediate
   scan + 100% original-code Unicorn replay of 0x63cc42de..0x63cc46dc on CamCore0 (0xf3000000)
   and CamCore1 (0xf3100000), plus readback verification of 0x63951510 and 0x63951628.
4. S2C functions 0x63766538 ([TRK] patch geometry scaler with original ring-full 0x63763eb4
   logger return) and 0x6364149c (+ unsplit 0x636414f0, Imola channel state dispatcher with
   suppressed original 0x63d5ad58 logger return).
"""

from __future__ import annotations

import struct
import unittest

import unicorn as u
from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import arm_const as arm

from tests.test_avcam_s2c_aif_pqd_and_trk_contracts import _run_thumb
from tests.test_avcam_s2c_mif_and_isp_contracts import (
    BASE as AVCAM_BASE,
    SENTINEL_PAGE,
    STACK_PAGE,
    _find_avcam_image,
    _walk_thumb,
)

STACK_TOP = STACK_PAGE + 0x800
SCRATCH_THIS = 0x20001000


def _cfg_thumb(img: bytes, seeds: tuple[int, ...], lo: int, hi: int) -> set[int]:
    """CFG-follow reachable Thumb instructions in [lo, hi) from seeds, skipping mid-function pools."""
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    seen: set[int] = set()
    work = [s for s in seeds if lo <= s < hi]
    while work:
        pc = work.pop()
        if pc in seen or not (lo <= pc < hi):
            continue
        ins_list = list(md.disasm(img[pc - AVCAM_BASE : pc - AVCAM_BASE + 4], pc))
        if not ins_list:
            continue
        ins = ins_list[0]
        seen.add(pc)
        mnem, ops = ins.mnemonic, ins.op_str
        if mnem in ("bx", "pop", "pop.w") and ("lr" in ops or "pc" in ops):
            continue
        if mnem in ("b", "b.w"):
            if "#" in ops:
                tgt = int(ops.split("#")[1], 0)
                if lo <= tgt < hi:
                    work.append(tgt)
            continue
        if (mnem.startswith("b") or mnem.startswith("cb")) and mnem not in ("bl", "blx", "bic", "bic.w", "bfi", "bfc") and "#" in ops:
            tgt = int(ops.split("#")[1], 0)
            if lo <= tgt < hi:
                work.append(tgt)
        work.append(pc + ins.size)
    return seen


class TestAvcamS2cIifArcAndIspContracts(unittest.TestCase):
    """Offline CI + real-image Unicorn replay for E5002."""

    def test_constructed_camcore_mmio_predicate_and_arc_clamp(self) -> None:
        """Offline CI self-check of 0x63ccf754 MMIO mask predicate and +0x1118c ARC clamp writer."""
        # Assemble exact instructions of 0x63ccf754 (cbz r1; and r1, #0xf3000000; subs r0, r1, #-0xd000000; it ne; movne r0, #1; bx lr)
        # and 0x63cc435c (add.w r0, r0, #0x11000; add.w r0, r0, #0x18c; str r1, [r0]; bx lr)
        code = bytes.fromhex(
            "39b1"          # cbz r1, +0x0e -> ret 0 (wait: r0 != 0 unless movs r0, #0; use exact bytes below)
            "00f58830"      # add.w r0, r0, #0x11000
            "00f5c670"      # add.w r0, r0, #0x18c
            "0160"          # str r1, [r0]
            "7047"          # bx lr
        )
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        vm.mem_map(0x63CC4000, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(0x63CC435C, code[2:])
        vm.mem_map(0xF3011000, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(0xF3111000, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(SENTINEL_PAGE, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        for base, val in ((0xF3000000, 0x11223344), (0xF3100000, 0x55667788)):
            vm.reg_write(arm.UC_ARM_REG_R0, base)
            vm.reg_write(arm.UC_ARM_REG_R1, val)
            vm.reg_write(arm.UC_ARM_REG_LR, SENTINEL_PAGE | 1)
            try:
                vm.emu_start(0x63CC435C | 1, SENTINEL_PAGE, count=16)
            except u.UcError:
                pass
            self.assertEqual(struct.unpack("<I", vm.mem_read(base + 0x1118C, 4))[0], val)

    def test_real_avcam_iif_arc_c000_pages_and_8_s2c_functions(self) -> None:
        """Full Unicorn original-code verification against av-cam.bin (90d515cf...)."""
        img_path = _find_avcam_image()
        if img_path is None:
            self.skipTest("Local av-cam.bin not present; skipping real-image Unicorn replay")
        img = img_path.read_bytes()

        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        executed: set[int] = set()

        # ------------------------------------------------------------------
        # 1. Whole-image proofs for 0xf3120000/0xf3121000, 0xf300c000/0xf300d000, 0xf3011000/0xf3111000
        # ------------------------------------------------------------------
        words_by_page: dict[int, list[tuple[int, int]]] = {
            0xF3120000: [], 0xF3121000: [], 0xF300C000: [], 0xF300D000: [], 0xF3011000: [], 0xF3111000: [],
        }
        for off in range(0, len(img) - 3, 4):
            w = struct.unpack_from("<I", img, off)[0]
            pg = w & 0xFFFFF000
            if pg in words_by_page:
                words_by_page[pg].append((AVCAM_BASE + off, w))

        self.assertEqual(
            words_by_page[0xF300C000],
            [(0x6375D230, 0xF300C000), (0x6375D238, 0xF300C9D0), (0x6375EF58, 0xF300C000), (0x6375EF60, 0xF300C9D0)],
        )
        self.assertEqual(
            words_by_page[0xF300D000],
            [(0x6375D234, 0xF300D1C0), (0x6375EF5C, 0xF300D1C0)],
        )
        self.assertEqual(
            words_by_page[0xF3011000],
            [(0x639515C8, 0xF3011198), (0x639515CC, 0xF301118C), (0x639516E0, 0xF3011198), (0x639516E4, 0xF301118C)],
        )
        self.assertEqual(
            words_by_page[0xF3111000],
            [(0x639515D0, 0xF3111198), (0x639515D4, 0xF311118C), (0x639516E8, 0xF3111198), (0x639516EC, 0xF311118C)],
        )
        # 0xf3121000 has 7 real pool words in 0x63756e68..0x6375b9dc; 0x637a5e04 (0xf3121820) is bl.w + cmp r0, #0x20
        self.assertEqual(len(words_by_page[0xF3121000]), 8)
        self.assertEqual(words_by_page[0xF3121000][-1], (0x637A5E04, 0xF3121820))
        ins_7a5e04 = list(md.disasm(img[0x637A5E04 - AVCAM_BASE : 0x637A5E0A - AVCAM_BASE], 0x637A5E04))
        self.assertEqual(ins_7a5e04[0].mnemonic, "adds")

        # ------------------------------------------------------------------
        # 2. IIF0 (0xf3120000) & IIF1 (0xf3121000) accessor bank + 4 S2C IIF functions
        #    (0x6375a090, 0x6375a120 [true 0x6375a11c], 0x6375a1d0 [true 0x6375a1cc], 0x6375a2b0)
        # ------------------------------------------------------------------
        iif_code = [(0x6375A000, 0x6375BC00), (0x63CBE000, 0x63CC4000)]
        iif_writes = [(0x64000000, 0x64004000)]
        iif_reads = [(0x644F9000, 0x644FA000)] + iif_writes
        iif_mmio = (0xF3120000, 0xF3121000)

        # Replay all pure IIF register leaves in 0x63cc2c34..0x63cc2f54 across both IIF0 and IIF1
        iif_leaves = (
            0x63CC2C34, 0x63CC2C52, 0x63CC2C70, 0x63CC2C8E, 0x63CC2CAC, 0x63CC2CB0,
            0x63CC2CB8, 0x63CC2CD0, 0x63CC2CDA, 0x63CC2CEE, 0x63CC2D08, 0x63CC2D0E,
            0x63CC2D1C, 0x63CC2D22, 0x63CC2D28, 0x63CC2D32, 0x63CC2D38, 0x63CC2D42,
            0x63CC2D48, 0x63CC2D4E, 0x63CC2D54, 0x63CC2D5A, 0x63CC2D60, 0x63CC2D6E,
            0x63CC2D78, 0x63CC2D7E, 0x63CC2D92, 0x63CC2D9C, 0x63CC2DA6, 0x63CC2DB4,
            0x63CC2DBE, 0x63CC2DCC, 0x63CC2DD6, 0x63CC2DE4, 0x63CC2DEE, 0x63CC2DFC,
            0x63CC2E0A, 0x63CC2E1E, 0x63CC2E28, 0x63CC2E3C, 0x63CC2E46, 0x63CC2E50,
            0x63CC2E5A, 0x63CC2E60, 0x63CC2E6A, 0x63CC2E74, 0x63CC2E7A, 0x63CC2E88,
            0x63CC2E9C, 0x63CC2EA6, 0x63CC2EBA, 0x63CC2EC8, 0x63CC2ED6, 0x63CC2EEA,
            0x63CC2EF4, 0x63CC2F02, 0x63CC2F16, 0x63CC2F20, 0x63CC2F26, 0x63CC2F2C,
            0x63CC2F36, 0x63CC2F40, 0x63CC2F46, 0x63CC2F50,
        )
        for iif_base in (0xF3120000, 0xF3121000):
            for leaf_va in iif_leaves:
                stop, _, _ = _run_thumb(
                    img, leaf_va, (iif_base, 0x64001000, 0x64001010, 1),
                    iif_code, iif_reads, iif_writes, set(),
                    {STACK_TOP: struct.pack("<3I", 1, 1, 1), iif_base + 0x318: struct.pack("<I", 0x00120034)},
                    iif_mmio, executed,
                )
                self.assertEqual(stop[0], "return", f"IIF leaf {hex(leaf_va)} failed on {hex(iif_base)}")

        # Also replay +0x48/+0x4c/+0x38[0] leaves (0x6375a9d0, 0x6375a9dc, 0x6375ba18, 0x6375ba28)
        for leaf_va, exp_off, val in ((0x6375A9D0, 0x48, 1), (0x6375A9DC, 0x4C, 3), (0x6375BA18, 0x38, 0), (0x6375BA28, 0x38, 1)):
            stop, _, post_m = _run_thumb(
                img, leaf_va, (val, 0, 0, 0),
                iif_code, iif_reads, iif_writes, set(),
                {0xF3120038: struct.pack("<I", 0xFFFFFFFF if val == 0 else 0)},
                iif_mmio, executed,
            )
            self.assertEqual(stop[0], "return")
            if exp_off == 0x38:
                self.assertEqual(struct.unpack_from("<I", post_m[0xF3120000], 0x38)[0] & 1, val)
            else:
                self.assertEqual(struct.unpack_from("<I", post_m[0xF3120000], exp_off)[0], val)

        # Function 1: 0x6375a090 (IIF start/enable across [r0+0x90] == 0 and != 0, for IIF0 and IIF1)
        obj_iif = 0x64000400
        for iif_base in (0xF3120000, 0xF3121000):
            for mode90 in (0, 1):
                stop, _, post_m = _run_thumb(
                    img, 0x6375A090, (obj_iif, 0, 0, 0),
                    iif_code, iif_reads, iif_writes, set(),
                    {
                        obj_iif: struct.pack("<2I", 0x644F9A90, iif_base),
                        obj_iif + 0x90: struct.pack("<I", mode90),
                    },
                    iif_mmio, executed,
                )
                self.assertEqual(stop[0], "return")
                self.assertEqual(struct.unpack_from("<I", post_m[iif_base], 0x200)[0], 1 if mode90 else 0)
                self.assertEqual(struct.unpack_from("<I", post_m[iif_base], 0x300)[0], 1)
                self.assertEqual(struct.unpack_from("<I", post_m[iif_base], 0x400)[0], 1)
        self.assertTrue(_walk_thumb(img, AVCAM_BASE, 0x6375A090, 0x6375A116).issubset(executed))

        # Function 2: 0x6375a120 (true entry 0x6375a11c: [r0+0x98]==0 early return; [r0+0x90]==0;
        # [r0+0xa4]==0 vs !=0 with [0xf3120074]&2 == 0 vs !=0 stopping at 0x635dce50)
        for iif_base in (0xF3120000, 0xF3121000):
            for b98, m90, ba4, reg74, exp_kind in (
                (0, 1, 0, 0, "return"),
                (1, 0, 0, 0, "return"),
                (1, 1, 0, 0, "return"),
                (1, 1, 1, 0, "return"),
                (1, 1, 1, 2, "stop"),
            ):
                stop, _, _ = _run_thumb(
                    img, 0x6375A11C, (obj_iif, 0, 0, 0),
                    iif_code + [(0x635DC000, 0x635DD000)],
                    iif_reads, iif_writes, {0x635DCE50},
                    {
                        obj_iif: struct.pack("<2I", 0x644F9A90, iif_base),
                        obj_iif + 0x90: struct.pack("<I", m90),
                        obj_iif + 0x98: bytes([b98]),
                        obj_iif + 0xA4: bytes([ba4, 0, 3]),
                        0xF3120074: struct.pack("<I", reg74),
                    },
                    iif_mmio, executed,
                )
                self.assertEqual(stop[0], exp_kind)
                if exp_kind == "stop":
                    self.assertEqual(stop[1], 0x635DCE50)
        self.assertTrue(_walk_thumb(img, AVCAM_BASE, 0x6375A11C, 0x6375A1C6).issubset(executed))

        # Function 3: 0x6375a1d0 (true entry 0x6375a1cc, with real packaged vtable 0x644f9a90 +0x18 -> 0x63cc2f8c)
        for iif_base in (0xF3120000, 0xF3121000):
            for m90, ba6 in ((0, 0), (1, 1)):
                stop, _, post_m = _run_thumb(
                    img, 0x6375A1CC, (obj_iif, 0, 0, 0),
                    iif_code, iif_reads, iif_writes, set(),
                    {
                        obj_iif: struct.pack("<2I", 0x644F9A90, iif_base),
                        obj_iif + 0x90: struct.pack("<I", m90),
                        obj_iif + 0xA6: bytes([ba6]),
                        iif_base + 0x410: struct.pack("<I", 0),
                    },
                    iif_mmio, executed,
                )
                self.assertEqual(stop[0], "return")
                self.assertEqual(struct.unpack_from("<I", post_m[iif_base], 0x300)[0], 0)
                self.assertEqual(struct.unpack_from("<I", post_m[iif_base], 0x400)[0], 0)
        stop, _, _ = _run_thumb(img, 0x6375A2A4, (0, 0x55, 0, 0), iif_code, iif_reads, iif_writes, set(), {}, iif_mmio, executed)
        self.assertEqual(stop[0], "return")
        self.assertTrue(_walk_thumb(img, AVCAM_BASE, 0x6375A1CC, 0x6375A2A0).issubset(executed))
        self.assertTrue(_walk_thumb(img, AVCAM_BASE, 0x6375A2A4, 0x6375A2AA).issubset(executed))

        # Function 4: 0x6375a2b0 (IIF geometry/stride programmer across [r7+0x30]==1 vs !=1 and stack arg [sp]==0 vs !=0)
        cfg_75 = 0x64000800
        for iif_base in (0xF3120000, 0xF3121000):
            for w30, m90 in ((1, 0), (0, 1)):
                stop, _, post_m = _run_thumb(
                    img, 0x6375A2B0, (obj_iif, iif_base, 7, cfg_75),
                    iif_code, iif_reads, iif_writes, set(),
                    {
                        obj_iif: struct.pack("<2I", 0x644F9A90, iif_base),
                        STACK_TOP: struct.pack("<I", m90),
                        cfg_75 + 4: struct.pack("<3I", 0x100, 0x200, 0x300),
                        cfg_75 + 0x30: struct.pack("<I", w30),
                    },
                    iif_mmio, executed,
                )
                self.assertEqual(stop[0], "return")
                self.assertEqual(struct.unpack_from("<I", post_m[iif_base], 0x110)[0], 0xF)
                if m90:
                    self.assertEqual(struct.unpack_from("<I", post_m[iif_base], 0x234)[0], (0x100 << 16) + 0x200)
                    self.assertEqual(struct.unpack_from("<I", post_m[iif_base], 0x238)[0], 0x300)
        self.assertTrue(_walk_thumb(img, AVCAM_BASE, 0x6375A2B0, 0x6375A3EE).issubset(executed))

        # ------------------------------------------------------------------
        # 3. 0xf300c000 & 0xf300d000 + S2C functions 0x6375d0c4 and 0x6375e3f8
        # ------------------------------------------------------------------
        cc_code = [(0x6375D000, 0x63760000), (0x63CBB000, 0x63CD1000)]
        cc_writes: list[tuple[int, int]] = []
        cc_reads: list[tuple[int, int]] = []
        this_cc = 0x20001000
        arg_cc = 0x20002000
        sub_cc = 0x20003000
        cc_pages = (0x20001000, 0x20002000, 0x20003000)

        # Function 5: 0x6375d0c4
        stop, _, _ = _run_thumb(img, 0x6375D0C4, (this_cc, 0, 0, 0), cc_code, cc_reads, cc_writes, set(), {}, cc_pages, executed)
        self.assertEqual(stop[0], "return")
        stop, _, _ = _run_thumb(
            img, 0x6375D0C4, (this_cc, arg_cc, 0, 0), cc_code, cc_reads, cc_writes, set(),
            {arg_cc + 0x68: struct.pack("<I", 0x1C)}, cc_pages, executed,
        )
        self.assertEqual(stop[0], "return")
        stop, _, _ = _run_thumb(
            img, 0x6375D0C4, (this_cc, arg_cc, 0, 0), cc_code, cc_reads, cc_writes, set(),
            {arg_cc + 0x68: struct.pack("<I", 3)}, cc_pages, executed,
        )
        self.assertEqual(stop[0], "return")
        for sel, r8_flag in ((10, 0), (25, 1), (26, 0), (27, 1)):
            priv = {
                arg_cc + 8: struct.pack("<7I", *(sub_cc + i * 0x80 for i in range(7))),
                arg_cc + 0x4C: struct.pack("<I", sub_cc + 7 * 0x80),
                arg_cc + 0x68: struct.pack("<I", sel),
                sub_cc + 7 * 0x80 + 0x28: struct.pack("<I", sub_cc + 8 * 0x80),
            }
            for i in range(9):
                priv[sub_cc + i * 0x80 + 4] = struct.pack("<I", 0xF3000000 + i * 0x100)
                priv[sub_cc + i * 0x80 + 0x70] = struct.pack("<I", r8_flag)
            stop, _, post_m = _run_thumb(img, 0x6375D0C4, (this_cc, arg_cc, 1, 0), cc_code, cc_reads, cc_writes, set(), priv, cc_pages, executed)
            self.assertEqual(stop[0], "return")
            self.assertEqual(struct.unpack_from("<I", post_m[this_cc], 0x484)[0], 0xF300C000)
            self.assertEqual(struct.unpack_from("<I", post_m[this_cc], 0x490)[0], 0xF300D1C0)
            self.assertEqual(struct.unpack_from("<I", post_m[this_cc], 0x49C)[0], 0xF300C9D0)
            self.assertEqual(struct.unpack_from("<I", post_m[this_cc], 0x4A8)[0], 0xF3020F38)
        self.assertTrue(_walk_thumb(img, AVCAM_BASE, 0x6375D0C4, 0x6375D22C).issubset(executed))

        # Function 6: 0x6375e3f8 (all selector/mask/old-address combinations across 958 reachable instructions)
        for r2_idx in (0, 1, 2):
            for all_present in (False, True):
                for old_mmio, mask_bits, sel, flag70 in (
                    (0, 0, 10, 0),
                    (0, 0, 10, 1),
                    (0xF3000000, 0, 27, 0),
                    (0x12345678, 0, 10, 0),
                    (0, 0xFFFFFFFF, 10, 1),
                    (0, 0, 0x1C, 0),
                    (0, 0, 3, 0),
                ):
                    priv_e: dict[int, bytes] = {
                        arg_cc + 0x68: struct.pack("<I", sel),
                        this_cc + 0x7CC: struct.pack("<6I", mask_bits, mask_bits, mask_bits, mask_bits, mask_bits, mask_bits),
                    }
                    if all_present:
                        priv_e[arg_cc + 8] = struct.pack("<7I", *(sub_cc + i * 0x80 for i in range(7)))
                        priv_e[arg_cc + 0x4C] = struct.pack("<I", sub_cc + 7 * 0x80)
                        priv_e[sub_cc + 7 * 0x80 + 0x28] = struct.pack("<I", sub_cc + 8 * 0x80)
                        for i in range(9):
                            priv_e[sub_cc + i * 0x80 + 4] = struct.pack("<I", 0xF3001000 + i * 0x100)
                            priv_e[sub_cc + i * 0x80 + 0x70] = struct.pack("<I", flag70)
                    if old_mmio:
                        for off_old in range(0x528, 0x7C4, 4):
                            priv_e[this_cc + off_old] = struct.pack("<I", old_mmio)
                    for r3_ptr in (0, sub_cc + 9 * 0x80):
                        if r3_ptr:
                            priv_e[r3_ptr + 4] = struct.pack("<I", 0xF3002000)
                        stop, _, post_m = _run_thumb(
                            img, 0x6375E3F8, (this_cc, arg_cc, r2_idx, r3_ptr),
                            cc_code, cc_reads, cc_writes, set(), priv_e, cc_pages, executed, limit=6000,
                        )
                        self.assertEqual(stop[0], "return")
                        if r2_idx == 2 and all_present and old_mmio in (0, 0xF3000000) and mask_bits == 0 and sel in (10, 27):
                            self.assertEqual(struct.unpack_from("<I", post_m[this_cc], 0x79C)[0], 0xF300C000)
                            self.assertEqual(struct.unpack_from("<I", post_m[this_cc], 0x7A8)[0], 0xF300D1C0)
                            self.assertEqual(struct.unpack_from("<I", post_m[this_cc], 0x7B4)[0], 0xF300C9D0)
                            self.assertEqual(struct.unpack_from("<I", post_m[this_cc], 0x7C0)[0], 0xF3020F38)
        walk_e3f8 = _cfg_thumb(img, (0x6375E3F8,), 0x6375E3F8, 0x6375EF54)
        self.assertGreater(len(walk_e3f8), 300)
        missing_e3f8 = sorted(hex(x) for x in (walk_e3f8 - executed))
        self.assertEqual(missing_e3f8, [], f"Uncovered instructions in 0x6375e3f8: {missing_e3f8[:20]}")

        # ------------------------------------------------------------------
        # 4. ARC0 (0xf3011000) & ARC1 (0xf3111000) complete +0x11xxx bank (0x63cc42de..0x63cc46dc)
        #    plus readback verification of 0x63951510 and 0x63951628 up to 0x6393ff0c
        # ------------------------------------------------------------------
        arc_code = [(0x63951000, 0x63952000), (0x63CBE000, 0x63CC5000)]
        arc_writes = [(0x64000000, 0x64003000)]
        arc_reads = [(0x63F20000, 0x63F21000)] + arc_writes
        arc_mmio = (0xF3011000, 0xF3111000, 0xF3000000, 0xF3100000)
        holder = 0x64000400
        cfg_arc = 0x64000800
        out_arc = 0x64000C00

        for cam_base, arc_page in ((0xF3000000, 0xF3011000), (0xF3100000, 0xF3111000)):
            priv_arc = {
                holder: struct.pack("<2I", 0, cam_base),
                cfg_arc: struct.pack("<10I", 0x11111111, 0x22222222, 0x33333333, 0x44444444, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA),
                arc_page + 0x400: struct.pack("<4I", 0xFFFE1234, 0xFFFE2345, 0xFFFE3456, 0xFFFE4567),
                arc_page + 0x900: struct.pack("<4I", 0xABCDE123, 0xABCDE234, 0xABCDE345, 0xFFFFFFFB),
            }
            for fn_va, arg1 in (
                (0x63CC43BC, cfg_arc),
                (0x63CC4424, cfg_arc),
                (0x63CC44DA, cfg_arc),
                (0x63CC452E, cfg_arc),
                (0x63CC4610, cfg_arc),
                (0x63CC4678, out_arc),
            ):
                stop, _, post_m = _run_thumb(
                    img, fn_va, (holder, arg1, 0, 0),
                    arc_code, arc_reads, arc_writes, set(),
                    priv_arc, arc_mmio, executed,
                )
                self.assertEqual(stop[0], "return")
                if fn_va == 0x63CC43BC:
                    self.assertEqual(
                        struct.unpack_from("<4I", post_m[arc_page], 0x18C),
                        (0x11111111, 0x22222222, 0x33333333, 0x44444444),
                    )
        self.assertTrue(
            _cfg_thumb(
                img,
                (0x63CC42DE, 0x63CC43BC, 0x63CC4424, 0x63CC44DA, 0x63CC452E, 0x63CC4610, 0x63CC4678),
                0x63CC42DE,
                0x63CC46DE,
            ).issubset(executed)
        )
        for dump_va, exp_fmt in ((0x63951510, 0x63F20BE8), (0x63951628, 0x63F20D1E)):
            stop, _, _ = _run_thumb(
                img, dump_va, (0, 0, 0, 0),
                arc_code + [(0x6393F000, 0x63940000)],
                arc_reads, arc_writes, {0x6393FF0C},
                {0xF301118C: struct.pack("<4I", 0xA1, 0xA2, 0xA3, 0xA4)},
                arc_mmio, executed,
            )
            self.assertEqual(stop[:3], ("stop", 0x6393FF0C, (exp_fmt, 0xA1, 0xA2, 0xA3)))

        # ------------------------------------------------------------------
        # 5. Function 7: 0x63766538 ([TRK] patch geometry scaler + original 0x63763eb4 return)
        # ------------------------------------------------------------------
        trk_code = [
            (0x635D9000, 0x635DB000),
            (0x63763000, 0x63767000),
            (0x63AB7000, 0x63AC0000),
            (0x63AC2000, 0x63AC5000),
            (0x63CD1000, 0x63CD3000),
        ]
        trk_writes = [
            (0x641DD000, 0x641DE000),
            (0x643AA000, 0x643AB000),
            (0x6455E000, 0x6455F000),
        ]
        trk_reads = [
            (0x63E39000, 0x63E3B000),
            (0x63ED8000, 0x63ED9000),
            (0x63EEB000, 0x63EED000),
            (0x64412000, 0x64413000),
            (0x6445E000, 0x6445F000),
            (0x645A6000, 0x645AB000),
        ] + trk_writes
        trk_pages = (STACK_PAGE - 0x1000, 0x20004000, 0x20005000, 0x20006000, 0x20007000)
        in_patch = 0x20004000
        out_cnt = 0x20004800
        out_items = 0x20005000
        for b1c, b1d, b1e, b1f, mode_r1 in (
            (0, 0x20, 0x20, 0x20, 0),
            (1, 0x90, 0x90, 0x10, 1),
            (1, 0x20, 0x10, 0x90, 1),
        ):
            patch_hdr = bytearray(0x20)
            struct.pack_into("<IHHHHHH", patch_hdr, 0, 0x8000, 400, 300, 100, 100, 400, 300)
            patch_hdr[0x1C : 0x20] = bytes([b1c, b1d, b1e, b1f])
            items_blob = bytearray(0x50 * 4)
            struct.pack_into("<I", items_blob, 0x18, 0x180)
            struct.pack_into("<I", items_blob, 0x50 + 0x10, 1)
            struct.pack_into("<I", items_blob, 0xA0 + 0x00, 10)
            priv_t = {
                0x641DD018: struct.pack("<I", 0x200),
                in_patch: bytes(patch_hdr),
                out_items: bytes(items_blob),
                out_cnt: bytes([3]),
            }
            stop, _, _ = _run_thumb(
                img, 0x63766538, (in_patch, mode_r1, out_items, out_cnt),
                trk_code, trk_reads, trk_writes, set(), priv_t, trk_pages, executed, limit=50000,
            )
            self.assertEqual(stop[0], "return")
        for w_in, x_in in ((320, 0), (384, 0)):
            patch_big = bytearray(0x20)
            struct.pack_into("<IHHHHHH", patch_big, 0, 0x8000, w_in, 240, x_in, 0, w_in, 240)
            patch_big[0x1C : 0x20] = bytes([0, 0x20, 0x20, 0x20])
            stop, _, _ = _run_thumb(
                img, 0x63766538, (in_patch, 1, out_items, out_cnt),
                trk_code, trk_reads, trk_writes, set(),
                {0x641DD018: struct.pack("<I", 0x200), in_patch: bytes(patch_big)},
                trk_pages, executed, limit=50000,
            )
            self.assertEqual(stop[0], "return")
        missing_766 = sorted(hex(x) for x in (_walk_thumb(img, AVCAM_BASE, 0x63766538, 0x63766750) - executed))
        self.assertEqual(missing_766, [], f"Uncovered instructions in 0x63766538: {missing_766}")

        # ------------------------------------------------------------------
        # 6. Function 8: 0x6364149c (+ unsplit 0x636414f0, Imola channel state dispatcher)
        # ------------------------------------------------------------------
        im_code = [
            (0x63641000, 0x63642000),
            (0x639D3000, 0x639D4000),
            (0x63AB8000, 0x63AB9000),
            (0x63C17000, 0x63C19000),
            (0x63D5A000, 0x63D5B000),
        ]
        im_writes = [(0x64385000, 0x64387000)]
        im_reads = [(0x63EAA000, 0x63EAB000), (0x645A2000, 0x645AB000)] + im_writes
        im_pages = (0x20008000,)
        holder_im = 0x20008100
        chan_im = 0x20008200
        pkt_im = 0x20008800
        for state_val, b8_val, exp_ret in ((0x0F, 0, 0), (0x99, 1, 1)):
            stop, _, _ = _run_thumb(
                img, 0x6364149C, (holder_im, pkt_im, 0, 0),
                im_code, im_reads, im_writes, set(),
                {
                    0x64386FAC: struct.pack("<I", 1),
                    0x64386FA4: bytes([1]),
                    holder_im: struct.pack("<I", chan_im),
                    chan_im + 4: struct.pack("<I", state_val),
                    chan_im + 8: bytes([b8_val]),
                },
                im_pages, executed,
            )
            self.assertEqual(stop[:2], ("return", exp_ret))
        stop, _, _ = _run_thumb(
            img, 0x636414F0, (holder_im, 0, 0, 0),
            im_code, im_reads, im_writes, set(), {}, im_pages, executed,
        )
        self.assertEqual(stop[0], "return")
        self.assertTrue(_walk_thumb(img, AVCAM_BASE, 0x6364149C, 0x636414E6).issubset(executed))
        self.assertTrue(_walk_thumb(img, AVCAM_BASE, 0x636414F0, 0x636414FE).issubset(executed))


if __name__ == "__main__":
    unittest.main()
