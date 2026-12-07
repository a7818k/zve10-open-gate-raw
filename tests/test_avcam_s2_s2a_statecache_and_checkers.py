"""Unicorn original-code replays for S2A STATECACHE, Release, RedEyeReductionMode, and RefocusPoint (E4001).

Offline CI executes a synthetic Thumb fixture test with zero proprietary bytes.
When a local unpacked ILCE-6400 2.00 ``av-cam.bin`` (SHA-256 ``90d515cf...``)
is present, the suite replays all 18 S2A functions covered by E4001:

- 5 ``SPEC_READY`` functions with 100% instruction coverage and zero synthesized
  callee returns: ``0x6377e786`` (true entry ``0x6377e780``, ``Release``),
  ``0x63bd6ea0`` (``RedEyeReductionMode``), ``0x6368c198`` (``STATECACHE``
  ``ENC_STOP_COMP``), ``0x6368cf2c`` (``ENC_PREPROC_COMP``), and ``0x6368d08c``
  (``ENC_POSTPROC_COMP``).
- 13 ``DECOMPILED`` functions: ``0x63bd9968`` (``RefocusPoint_X``/``Y``) and the
  remaining 12 S2A ``STATECACHE`` functions (``0x6368bd94``, ``0x6368bf20``,
  ``0x6368c060``, ``0x6368cacc``, ``0x6368cc20``, ``0x6368e5f8``, ``0x6368e6a8``,
  ``0x6368e780``, ``0x6368eae4``, ``0x6368eb5c``, ``0x6368ec34``, ``0x6368f654``),
  plus PIC resolution of all 31 ``[STATECACHE]`` strings.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import unittest

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from capstone.arm import ARM_OP_MEM, ARM_REG_PC

try:
    import unicorn as u
    from unicorn import arm_const as arm
    HAVE_UNICORN = True
except ImportError:  # pragma: no cover
    HAVE_UNICORN = False

ROOT = Path(__file__).resolve().parents[1]
ORIL_BASE = 0x635C6000
AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"

AVCAM_CANDIDATES = (
    ROOT / "artifacts" / "qemu-a6400" / "capture-20261117" / "run" / "av-cam.bin",
    ROOT / "firmware" / "extracted_a6400" / "firmware.tar_unpacked" / "0700_part_image" / "dev" / "nflasha3_unpacked" / "av-cam.bin",
    ROOT / "firmware" / "extracted_Update_ILCE6400V200" / "firmware.tar_unpacked" / "0700_part_image" / "dev" / "nflasha3_unpacked" / "av-cam.bin",
    Path(r"C:\Users\scosmiuc\OneDrive - Microsoft\Documents\VSCode Repos\sony-a6400-research\firmware\extracted_a6400\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin"),
)


def _find_avcam_bytes() -> bytes | None:
    for cand in AVCAM_CANDIDATES:
        if cand.is_file():
            blob = cand.read_bytes()
            if len(blob) == 16674456 and hashlib.sha256(blob).hexdigest() == AVCAM_SHA256:
                return blob
    return None


@unittest.skipUnless(HAVE_UNICORN, "unicorn required")
class TestSyntheticStateCacheHarness(unittest.TestCase):
    """Offline CI test proving the tail-branch SPEC_READY Unicorn harness with synthetic Thumb bytes."""

    def test_synthetic_tail_wrapper_preserves_sp_lr_and_arguments(self) -> None:
        # 0x20000: push {r4, lr}; mov r4, r0; ldr r0, [r1, #4]; mov r1, r0; mov r0, r4; pop.w {r4, lr}; b.w 0x20100
        # 0xB510, 0x4604, 0x6848, 0x4601, 0x4620, 0xE8BD 0x4010, 0xF000 0xB876 (b.w +0xec -> 0x20100)
        code = struct.pack(
            "<HHHHH",
            0xB510,
            0x4604,
            0x6848,
            0x4601,
            0x4620,
        ) + struct.pack("<HHHH", 0xE8BD, 0x4010, 0xF000, 0xB877)
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        vm.mem_map(0x20000, 0x1000, u.UC_PROT_ALL)
        vm.mem_map(0x30000, 0x1000, u.UC_PROT_ALL)
        vm.mem_write(0x20000, code)
        vm.mem_write(0x30100, struct.pack("<II", 0x11111111, 0xCAFEBABE))
        sp0 = 0x30800
        sent = 0x30F00
        vm.reg_write(arm.UC_ARM_REG_R0, 0x30040)
        vm.reg_write(arm.UC_ARM_REG_R1, 0x30100)
        vm.reg_write(arm.UC_ARM_REG_SP, sp0)
        vm.reg_write(arm.UC_ARM_REG_LR, sent | 1)
        seen: set[int] = set()
        vm.hook_add(u.UC_HOOK_CODE, lambda _uc, pc, _sz, _u: seen.add(pc) if pc != 0x20100 else None)
        vm.emu_start(0x20001, 0x20100, count=32)
        self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), 0x20100)
        self.assertEqual(vm.reg_read(arm.UC_ARM_REG_SP), sp0)
        self.assertEqual(vm.reg_read(arm.UC_ARM_REG_LR), sent | 1)
        self.assertEqual(vm.reg_read(arm.UC_ARM_REG_R0), 0x30040)
        self.assertEqual(vm.reg_read(arm.UC_ARM_REG_R1), 0xCAFEBABE)
        self.assertEqual(len(seen), 7)


@unittest.skipUnless(HAVE_UNICORN, "unicorn required")
class TestAvcamS2aStateCacheAndCheckers(unittest.TestCase):
    """Original-code Unicorn verification of S2A functions and STATECACHE strings (E4001)."""

    data: bytes

    @classmethod
    def setUpClass(cls) -> None:
        blob = _find_avcam_bytes()
        if blob is None:
            raise unittest.SkipTest("local unpacked av-cam.bin (90d515cf...) not present")
        cls.data = blob
        cls.md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        cls.md.detail = True
        cls.md.skipdata = True

    def _cstr(self, va: int) -> str:
        off = va - ORIL_BASE
        end = self.data.index(b"\x00", off)
        return self.data[off:end].decode("ascii")

    def _fn_pcs(self, start_va: int, end_va: int) -> set[int]:
        return {
            ins.address
            for ins in self.md.disasm(self.data[start_va - ORIL_BASE:end_va - ORIL_BASE], start_va)
        }

    def test_all_31_statecache_strings_resolve_via_pic(self) -> None:
        resolved: set[str] = set()
        reg_pool: dict[int, int] = {}
        for ins in self.md.disasm(
            self.data[0x6368B800 - ORIL_BASE:0x63690000 - ORIL_BASE], 0x6368B800
        ):
            if ins.id == 0:
                continue
            if ins.mnemonic.startswith("ldr"):
                for op in ins.operands:
                    if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
                        t = ((ins.address + 4) & ~3) + op.mem.disp
                        reg_pool[ins.operands[0].reg] = struct.unpack_from(
                            "<I", self.data, t - ORIL_BASE
                        )[0]
                        break
            elif ins.mnemonic == "add" and ", pc" in ins.op_str:
                reg = ins.operands[0].reg
                if reg in reg_pool:
                    sva = (reg_pool[reg] + ins.address + 4) & 0xFFFFFFFF
                    off = sva - ORIL_BASE
                    if 0 <= off < len(self.data) - 16 and self.data[off:off + 12] == b"[STATECACHE]":
                        txt = self._cstr(sva)
                        resolved.add(txt)
        no_newline = {s for s in resolved if "\n" not in s}
        self.assertEqual(len(no_newline), 31)
        self.assertEqual(len(resolved), 147)

    def test_release_and_optical_checkers_zero_synthesized_returns(self) -> None:
        # Covers S2A SPEC_READY functions 0x6377e786 (true entry 0x6377e780) and 0x63bd6ea0,
        # plus DECOMPILED function 0x63bd9968 (RefocusPoint_X / RefocusPoint_Y).
        stack_va, buf_va, sent_va = 0x13000000, 0x13002000, 0x13004000
        consumer_va = 0x6393F794
        code_pages = (
            0x6377E000, 0x63CD6000, 0x63BD6000, 0x63BD9000, 0x63BE0000,
            0x6393F000, 0x63AB7000, 0x63AB8000, 0x63AB9000, 0x63ABB000,
            0x63ABC000, 0x63ABD000, 0x63ABE000, 0x63ABF000, 0x63AC2000,
            0x63AC4000, 0x635D9000,
        )
        data_pages = (
            0x63E39000, 0x63E3A000, 0x63ED8000, 0x63EF2000, 0x63F7D000,
            0x63F81000, 0x63F85000, 0x63F86000, 0x64040000, 0x643AA000,
            0x64408000, 0x6455E000, 0x645A6000, 0x645AB000,
        )

        def run_case(entry_va: int, r0: int, r1: int, init_writes: list[tuple[int, bytes]]):
            vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
            for p in sorted(set(code_pages + data_pages)):
                vm.mem_map(p, 0x1000, u.UC_PROT_ALL)
                vm.mem_write(p, self.data[p - ORIL_BASE:p - ORIL_BASE + 0x1000])
            vm.mem_map(stack_va, 0x2000, u.UC_PROT_ALL)
            vm.mem_map(buf_va, 0x1000, u.UC_PROT_ALL)
            vm.mem_map(sent_va, 0x1000, u.UC_PROT_ALL)
            for addr, blob in init_writes:
                vm.mem_write(addr, blob)

            sp0 = stack_va + 0x1F00
            vm.reg_write(arm.UC_ARM_REG_R0, r0)
            vm.reg_write(arm.UC_ARM_REG_R1, r1)
            vm.reg_write(arm.UC_ARM_REG_SP, sp0)
            vm.reg_write(arm.UC_ARM_REG_LR, sent_va | 1)

            seen: set[int] = set()
            formatted: list[str] = []

            def on_code(uc, pc, _sz, _u):
                if pc in (sent_va, consumer_va):
                    if pc == consumer_va:
                        buf_ptr = uc.reg_read(arm.UC_ARM_REG_R1)
                        length = uc.reg_read(arm.UC_ARM_REG_R2)
                        raw = bytes(uc.mem_read(buf_ptr, length + 1))
                        self.assertEqual(raw[length], 0)
                        formatted.append(raw[:length].decode("ascii"))
                    uc.emu_stop()
                    return
                seen.add(pc)

            vm.hook_add(u.UC_HOOK_CODE, on_code)
            vm.emu_start(entry_va | 1, sent_va, count=8000)
            end_pc = vm.reg_read(arm.UC_ARM_REG_PC)
            self.assertIn(end_pc, (sent_va, consumer_va))
            if end_pc == sent_va:
                self.assertEqual(vm.reg_read(arm.UC_ARM_REG_SP), sp0)
            return seen, end_pc, formatted

        # 1) Release (0x6377e780..0x6377e7a8, Phase 0 push at 0x6377e786)
        rel_pcs = self._fn_pcs(0x6377E780, 0x6377E7A8)
        rel_cov: set[int] = set()
        for gate in (0x00, 0xFE, 0x01, 0xFF):
            for obj_id in (0, 7, -1 & 0xFFFFFFFF):
                seen, end_pc, texts = run_case(
                    0x6377E780,
                    0x12345678,
                    buf_va + 0x100,
                    [(0x6404024A, bytes([gate])), (buf_va + 0x100, struct.pack("<I", obj_id))],
                )
                rel_cov |= seen
                if gate & 1:
                    self.assertEqual(end_pc, consumer_va)
                    signed_id = obj_id - (1 << 32) if obj_id & 0x80000000 else obj_id
                    self.assertEqual(texts, [f"IMG:[Release]id{signed_id}"])
                else:
                    self.assertEqual(end_pc, sent_va)
                    self.assertEqual(texts, [])
        self.assertEqual(rel_pcs - rel_cov, set())

        # 2) RedEyeReductionMode (0x63bd6ea0..0x63bd6eca)
        red_pcs = self._fn_pcs(0x63BD6EA0, 0x63BD6ECA)
        red_cov: set[int] = set()
        for marker in (0, 1, 2):
            for saved_w, req_b in ((0, 0), (1, 1), (0, 1), (255, 0), (0xFFFFFFFF, 1)):
                msg = bytearray(16)
                msg[8] = req_b
                seen, end_pc, texts = run_case(
                    0x63BD6EA0,
                    buf_va + 0x200,
                    marker,
                    [(0x64408070, struct.pack("<I", saved_w)), (buf_va + 0x200, bytes(msg))],
                )
                red_cov |= seen
                if marker == 1 and saved_w != req_b:
                    self.assertEqual(end_pc, consumer_va)
                    s_cur = saved_w - (1 << 32) if saved_w & 0x80000000 else saved_w
                    self.assertEqual(
                        texts,
                        [f"FW: LiroSeq ParamCheckErr@CheckSetRedEyeReductionMode[RedEyeReductionMode] cur:{s_cur} req:{req_b}"],
                    )
                else:
                    self.assertEqual(end_pc, sent_va)
        self.assertEqual(red_pcs - red_cov, set())

        # 3) RefocusPoint_X / RefocusPoint_Y (0x63bd9968..0x63bd99b6, DECOMPILED per E2057)
        ref_pcs = self._fn_pcs(0x63BD9968, 0x63BD99B6)
        ref_cov: set[int] = set()
        for marker, sx, sy, rx, ry in (
            (0, 10, 20, 30, 40),
            (1, 320, 240, 320, 240),
            (1, 0, 240, 65535, 240),
            (1, 320, 100, 320, 32768),
        ):
            msg = bytearray(16)
            struct.pack_into("<HH", msg, 8, rx, ry)
            seen, end_pc, texts = run_case(
                0x63BD9968,
                buf_va + 0x300,
                marker,
                [(0x64408204, struct.pack("<HH", sx, sy)), (buf_va + 0x300, bytes(msg))],
            )
            ref_cov |= seen
            if marker == 1 and sx != rx:
                self.assertEqual(end_pc, consumer_va)
                self.assertEqual(
                    texts,
                    [f"FW: LiroSeq ParamCheckErr@CheckSetMovieAFRefocusPoint[RefocusPoint_X] cur:{sx} req:{rx}"],
                )
            elif marker == 1 and sy != ry:
                self.assertEqual(end_pc, consumer_va)
                self.assertEqual(
                    texts,
                    [f"FW: LiroSeq ParamCheckErr@CheckSetMovieAFRefocusPoint[RefocusPoint_Y] cur:{sy} req:{ry}"],
                )
            else:
                self.assertEqual(end_pc, sent_va)
        self.assertEqual(ref_pcs - ref_cov, set())

    def test_statecache_3_spec_ready_tail_wrappers_and_12_decompiled_methods(self) -> None:
        stack_va, buf_va, sent_va, stub_va = 0x10000000, 0x10002000, 0x10004000, 0x10005000
        guard_va, supp_va, logger_va = 0x64386FAC, 0x64386FA4, 0x63D5AD58
        valloc_va = 0x635DD4AC

        base_pages = (
            0x6368B000, 0x6368C000, 0x6368D000, 0x6368E000, 0x6368F000,
            0x639D3000, 0x63A92000, 0x63A93000, 0x63AB8000, 0x63C15000,
            0x63C3E000, 0x63C50000, 0x63D5A000, 0x63D87000,
            0x63EB3000, 0x63EB4000, 0x63EB5000,
            0x64385000, 0x64386000,
            0x64523000, 0x64559000, 0x645A2000, 0x645A6000, 0x645AA000,
        )

        def make_vm():
            vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
            # Dynamically map any read/exec page inside av-cam.bin if touched, or pre-map declared pages
            for p in sorted(set(base_pages)):
                vm.mem_map(p, 0x1000, u.UC_PROT_ALL)
                vm.mem_write(p, self.data[p - ORIL_BASE:p - ORIL_BASE + 0x1000])
            vm.mem_map(stack_va, 0x2000, u.UC_PROT_ALL)
            vm.mem_map(buf_va, 0x1000, u.UC_PROT_ALL)
            vm.mem_map(sent_va, 0x1000, u.UC_PROT_ALL)
            vm.mem_map(stub_va, 0x1000, u.UC_PROT_ALL)
            vm.mem_write(stack_va, b"\xcc" * 0x2000)
            vm.mem_write(buf_va, b"\x00" * 0x1000)
            # Synthetic vtable method at stub_va: movs r0, #0; bx lr (used ONLY in DECOMPILED tests)
            vm.mem_write(stub_va, struct.pack("<HH", 0x2000, 0x4770))
            vm.mem_write(guard_va, struct.pack("<I", 1))
            vm.mem_write(supp_va, b"\x01")
            return vm

        def setup_objects(vm, ch_byte: int = 0x82, err_word: int = 0xDEADBEEF):
            this_va = buf_va + 0x000
            holder_va = buf_va + 0x200
            ctx_va = buf_va + 0x240
            vobj_va = buf_va + 0x280
            vtbl_va = buf_va + 0x300
            arg1_va = buf_va + 0x400
            inner_va = buf_va + 0x440
            sub160_va = buf_va + 0x500
            sub164_va = buf_va + 0x540

            vm.mem_write(this_va + 0x04, struct.pack("<I", holder_va))
            vm.mem_write(this_va + 0x0C, struct.pack("<I", vobj_va))
            vm.mem_write(this_va + 0x18, struct.pack("<I", 1))  # index for 0x63c502a0
            vm.mem_write(this_va + 0x160, struct.pack("<II", sub160_va, sub164_va))
            vm.mem_write(holder_va, struct.pack("<I", ctx_va))
            vm.mem_write(ctx_va + 0x04, struct.pack("<II", ch_byte & 0xFFFFFFFF, 0x30001))
            vm.mem_write(vobj_va, struct.pack("<I", vtbl_va))
            for slot in (0x08, 0x34, 0x5C, 0x68):
                vm.mem_write(vtbl_va + slot, struct.pack("<I", stub_va | 1))

            vm.mem_write(arg1_va, struct.pack("<II", inner_va, err_word))
            vm.mem_write(inner_va + 0x00, struct.pack("<IIII", 0x55667788, err_word, 0x0B0A0012, 0x01))
            vm.mem_write(inner_va + 0x10, struct.pack("<IHBB", 0x00120003, 0x0405, 0x06, 0x07))
            vm.mem_write(sub160_va, struct.pack("<I", 0xABCD0001))
            vm.mem_write(sub164_va, struct.pack("<III", 0, 0xABCD0002, 0xABCD0003))
            return this_va, arg1_va, inner_va

        # Part A: 3 SPEC_READY STATECACHE tail-wrappers (ZERO synthesized returns; vtbl/valloc never touched!)
        for fn_va, end_va, tail_va, expected_fmt, expected_r2 in (
            (0x6368C198, 0x6368C22A, 0x6368BD94, "[STATECACHE]ENC_STOP_COMP err = %x", 7),
            (0x6368CF2C, 0x6368CFAA, 0x6368CE54, "[STATECACHE]ENC_PREPROC_COMP", 0),
            (0x6368D08C, 0x6368D10A, 0x6368CFB4, "[STATECACHE]ENC_POSTPROC_COMP", 0),
        ):
            fn_pcs = self._fn_pcs(fn_va, end_va)
            for ch in (0x00, 0x03, 0x82, 0xFF):
                vm = make_vm()
                this_va, arg1_va, _inner_va = setup_objects(vm, ch_byte=ch)
                sp0 = stack_va + 0x1800
                vm.reg_write(arm.UC_ARM_REG_R0, this_va)
                vm.reg_write(arm.UC_ARM_REG_R1, arg1_va)
                vm.reg_write(arm.UC_ARM_REG_SP, sp0)
                vm.reg_write(arm.UC_ARM_REG_LR, sent_va | 1)
                seen: set[int] = set()
                logs: list[tuple[str, int]] = []

                def on_spec_code(uc, pc, _sz, _u):
                    self.assertNotEqual(pc, stub_va, "SPEC_READY path must never hit synthetic stub")
                    self.assertNotEqual(pc, valloc_va, "SPEC_READY path must never hit OSAL thunk")
                    if pc == tail_va:
                        uc.emu_stop()
                        return
                    seen.add(pc)
                    if pc == logger_va:
                        sp = uc.reg_read(arm.UC_ARM_REG_SP)
                        stk = struct.unpack("<6I", uc.mem_read(sp, 24))
                        logs.append((self._cstr(stk[4]), stk[1]))

                vm.hook_add(u.UC_HOOK_CODE, on_spec_code)
                vm.emu_start(fn_va | 1, tail_va, count=2000)
                self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), tail_va)
                self.assertEqual(vm.reg_read(arm.UC_ARM_REG_SP), sp0)
                self.assertEqual(vm.reg_read(arm.UC_ARM_REG_LR), sent_va | 1)
                self.assertEqual(vm.reg_read(arm.UC_ARM_REG_R0), this_va)
                self.assertEqual(vm.reg_read(arm.UC_ARM_REG_R2), expected_r2)
                self.assertEqual(fn_pcs - seen, set())
                self.assertEqual(len(logs), 2)
                self.assertEqual(logs[0][0], expected_fmt)
                expected_sxtb = (ch - 256) & 0xFFFFFFFF if ch & 0x80 else ch
                self.assertEqual(logs[0][1], expected_sxtb)

        # Part B: Replay all 12 remaining S2A STATECACHE functions to completion (DECOMPILED)
        def run_decompiled(fn_va: int, args: tuple[int, ...], valloc_rc: int = -1):
            vm = make_vm()
            # Map any additional rodata/data literal page on demand from image if read
            def on_unmapped(uc, _access, address, _size, _value, _user):
                p = address & ~0xFFF
                if ORIL_BASE <= p <= ORIL_BASE + len(self.data) - 0x1000:
                    uc.mem_map(p, 0x1000, u.UC_PROT_ALL)
                    uc.mem_write(p, self.data[p - ORIL_BASE:p - ORIL_BASE + 0x1000])
                    return True
                return False

            vm.hook_add(u.UC_HOOK_MEM_READ_UNMAPPED | u.UC_HOOK_MEM_FETCH_UNMAPPED, on_unmapped)
            this_va, arg1_va, inner_va = setup_objects(vm)
            resolved_args = [
                this_va if a == -10 else (arg1_va if a == -11 else (inner_va if a == -12 else a))
                for a in args
            ]
            for reg, val in zip(
                (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3),
                resolved_args,
            ):
                vm.reg_write(reg, val)
            sp0 = stack_va + 0x1800
            vm.reg_write(arm.UC_ARM_REG_SP, sp0)
            vm.reg_write(arm.UC_ARM_REG_LR, sent_va | 1)

            logs: list[str] = []

            def on_dec_code(uc, pc, _sz, _u):
                if pc == sent_va:
                    uc.emu_stop()
                    return
                if pc == valloc_va:
                    # Stage OSAL valloc return (DECOMPILED boundary)
                    lr = uc.reg_read(arm.UC_ARM_REG_LR)
                    uc.reg_write(arm.UC_ARM_REG_R0, valloc_rc & 0xFFFFFFFF)
                    uc.reg_write(arm.UC_ARM_REG_PC, lr)
                    return
                if pc == logger_va:
                    sp = uc.reg_read(arm.UC_ARM_REG_SP)
                    stk = struct.unpack("<6I", uc.mem_read(sp, 24))
                    logs.append(self._cstr(stk[4]))

            vm.hook_add(u.UC_HOOK_CODE, on_dec_code)
            vm.emu_start(fn_va | 1, sent_va, count=20000)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), sent_va)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_SP), sp0)
            return logs

        # 0x6368bd94: test both r2 == 0x85 and r2 != 0x85 with nonzero valloc error -> logs error sndMsg
        for kind in (0x85, 0x06):
            logs = run_decompiled(0x6368BD94, (-10, 0x4E0, kind, -12), valloc_rc=-18)
            self.assertIn("[STATECACHE]error sndMsg : %s %u @%s:", logs)

        for fn_va, expected_sub in (
            (0x6368BF20, "[STATECACHE]ENC_STOP_ACK"),
            (0x6368C060, "[STATECACHE]ENC_STOP_COMP"),
            (0x6368CACC, "[STATECACHE]ENC_START_COMP"),
            (0x6368CC20, "[STATECACHE]ENC_OPEN_COMP"),
            (0x6368E5F8, "[STATECACHE]fatal error."),
            (0x6368E6A8, "[STATECACHE]ENC_CUT_COMP"),
            (0x6368E780, "[STATECACHE]ENC_THM_COMP"),
            (0x6368EAE4, "[STATECACHE]EXEC_RESET_COMMAND err = %x"),
            (0x6368EB5C, "[STATECACHE]ENC_CUT_COMP"),
            (0x6368EC34, "[STATECACHE]ENC_THM_COMP"),
            (0x6368F654, "[STATECACHE]ENC_STOP_ACK"),
        ):
            logs = run_decompiled(fn_va, (-10, -11), valloc_rc=-18)
            self.assertIn(expected_sub, logs, f"fn {fn_va:#x} logs={logs}")

    def test_cdiag_dbgcmd_re_seqid_pmv_and_panorama_stitch_replays(self) -> None:
        stack_va, buf_va, sent_va, stub_va = 0x11000000, 0x11002000, 0x1100A000, 0x1100B000

        def make_lazy_vm():
            vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)

            def on_unmapped(uc, _access, address, _size, _value, _user):
                p = address & ~0xFFF
                if ORIL_BASE <= p <= ORIL_BASE + len(self.data) - 0x1000:
                    uc.mem_map(p, 0x1000, u.UC_PROT_ALL)
                    uc.mem_write(p, self.data[p - ORIL_BASE:p - ORIL_BASE + 0x1000])
                    return True
                return False

            vm.hook_add(
                u.UC_HOOK_MEM_READ_UNMAPPED
                | u.UC_HOOK_MEM_WRITE_UNMAPPED
                | u.UC_HOOK_MEM_FETCH_UNMAPPED,
                on_unmapped,
            )
            for va, sz in ((stack_va, 0x2000), (buf_va, 0x6000), (sent_va, 0x1000), (stub_va, 0x1000)):
                vm.mem_map(va, sz, u.UC_PROT_ALL)
            vm.mem_write(stack_va, b"\x00" * 0x2000)
            vm.mem_write(buf_va, b"\x00" * 0x6000)
            # stub_va+0: movw r0, #0x2040; movt r0, #0x1100; bx lr (returns buf_va + 0x40)
            vm.mem_write(stub_va, struct.pack("<HHHHH", 0xF242, 0x0040, 0xF2C1, 0x1000, 0x4770))
            return vm

        # 1) CDIAG (0x639ffd68): non-null output fills 17B record natively; null output logs [CDIAG]
        for out_ptr in (buf_va + 0x100, 0):
            vm = make_lazy_vm()
            ctx_ptr = buf_va + 0x000
            vm.mem_write(ctx_ptr + 0x2D8, struct.pack("<I", 0x000001AB))
            sp0 = stack_va + 0x1800
            vm.reg_write(arm.UC_ARM_REG_R0, ctx_ptr)
            vm.reg_write(arm.UC_ARM_REG_R1, out_ptr)
            vm.reg_write(arm.UC_ARM_REG_SP, sp0)
            vm.reg_write(arm.UC_ARM_REG_LR, sent_va | 1)
            cdiag_logs: list[str] = []

            def on_cdiag(uc, pc, _sz, _u):
                if pc == sent_va:
                    uc.emu_stop()
                    return
                if pc == 0x63C154F4:
                    cdiag_logs.append(self._cstr(uc.reg_read(arm.UC_ARM_REG_R0)))
                elif pc == 0x63D691AA:
                    lr = uc.reg_read(arm.UC_ARM_REG_LR)
                    uc.reg_write(arm.UC_ARM_REG_R0, 0)
                    uc.reg_write(arm.UC_ARM_REG_PC, lr)

            vm.hook_add(u.UC_HOOK_CODE, on_cdiag)
            vm.emu_start(0x639FFD68 | 1, sent_va, count=500)
            if out_ptr:
                self.assertEqual(vm.reg_read(arm.UC_ARM_REG_R0), 0)
                rec = bytes(vm.mem_read(out_ptr, 17))
                self.assertEqual((rec[0], rec[1], rec[4], rec[16]), (8, 1, 0, 0xAB))
                self.assertEqual(struct.unpack_from("<HII", rec, 6), (0, 0, 1))
                self.assertEqual(cdiag_logs, [])
            else:
                self.assertEqual(vm.reg_read(arm.UC_ARM_REG_R0), 2)
                self.assertEqual(len(cdiag_logs), 1)
                self.assertIn("[CDIAG]", cdiag_logs[0])

        # 2) DBGCMD (0x6360b784, 0x6360b7b8, 0x6360b7f0): 100% original code with guard-set 0x635ec8e8!
        for fn_va, field_off in ((0x6360B784, 0x14), (0x6360B7B8, 0x18), (0x6360B7F0, 0x10)):
            vm = make_lazy_vm()
            # Pre-map 0x635ec000..0x635ed000 & set guard word of 0x635ec8e8 ([0x635ec91e] PIC)
            # First run 0x635ec8ea..0x635ec8f2 or read literal pool directly:
            # 0x635ec8ea: ldr r6,[pc,#0x30] -> [0x635ec91c]; add r6,pc (0x635ec8ee + 4 = 0x635ec8f2)
            g_off = struct.unpack_from("<I", self.data, 0x635EC91C - ORIL_BASE)[0]
            s_off = struct.unpack_from("<I", self.data, 0x635EC924 - ORIL_BASE)[0]
            guard_addr = (0x635EC8F2 + g_off) & 0xFFFFFFFF
            sing_addr = (0x635EC900 + s_off) & 0xFFFFFFFF
            for a in (guard_addr, sing_addr):
                p = a & ~0xFFF
                vm.mem_map(p, 0x1000, u.UC_PROT_ALL)
                vm.mem_write(p, self.data[p - ORIL_BASE:p - ORIL_BASE + 0x1000])
            vm.mem_write(guard_addr, struct.pack("<I", 1))
            vm.mem_write(sing_addr + field_off, struct.pack("<I", 0x0000005A))
            sp0 = stack_va + 0x1800
            vm.reg_write(arm.UC_ARM_REG_R0, 1)
            vm.reg_write(arm.UC_ARM_REG_R1, buf_va + 0x200)
            vm.reg_write(arm.UC_ARM_REG_SP, sp0)
            vm.reg_write(arm.UC_ARM_REG_LR, sent_va | 1)
            dbg_logs: list[tuple[str, int]] = []

            def on_dbg(uc, pc, _sz, _u):
                if pc == sent_va:
                    uc.emu_stop()
                    return
                if pc == 0x63C154F4:
                    dbg_logs.append(
                        (self._cstr(uc.reg_read(arm.UC_ARM_REG_R0)), uc.reg_read(arm.UC_ARM_REG_R1))
                    )

            vm.hook_add(u.UC_HOOK_CODE, on_dbg)
            vm.emu_start(fn_va | 1, sent_va, count=1000)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), sent_va)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_R0), 0)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_SP), sp0)
            self.assertEqual(len(dbg_logs), 2)
            self.assertIn("[ADF][DBGCMD]", dbg_logs[0][0])
            self.assertEqual(dbg_logs[1][1], 0x5A)

        # 3) RE (0x63a8db22 [SFR][RE] and 0x637456ba [VEF][RE])
        for fn_va, vslot, store_off, tag_sub in (
            (0x63A8DB22, 0x160, 0x502C, "[SFR][RE]"),
            (0x637456BA, 0x174, 0x04F4, "[VEF][RE]"),
        ):
            vm = make_lazy_vm()
            vtbl_ptr = buf_va + 0x300
            vm.mem_write(vtbl_ptr + vslot, struct.pack("<I", stub_va | 1))
            sp0 = stack_va + 0x1800
            vm.reg_write(arm.UC_ARM_REG_R0, buf_va)
            vm.reg_write(arm.UC_ARM_REG_R1, 0x77)
            vm.reg_write(arm.UC_ARM_REG_R3, vtbl_ptr)
            vm.reg_write(arm.UC_ARM_REG_SP, sp0)
            vm.reg_write(arm.UC_ARM_REG_LR, sent_va | 1)
            re_logs: list[tuple[str, int]] = []

            def on_re(uc, pc, _sz, _u):
                if pc == sent_va:
                    uc.emu_stop()
                    return
                if pc == 0x63C154F4:
                    re_logs.append(
                        (self._cstr(uc.reg_read(arm.UC_ARM_REG_R0)), uc.reg_read(arm.UC_ARM_REG_R1))
                    )

            vm.hook_add(u.UC_HOOK_CODE, on_re)
            vm.emu_start(fn_va | 1, sent_va, count=500)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_R0), 0)
            self.assertEqual(
                struct.unpack("<I", bytes(vm.mem_read(buf_va + 0x40 + store_off, 4)))[0], 0x77
            )
            self.assertEqual(len(re_logs), 1)
            self.assertIn(tag_sub, re_logs[0][0])
            self.assertEqual(re_logs[0][1], 0x77)

        # 4) SEQID (0x63be129c SET_PROFILE_SAVE & 0x63be1334 SET_PROFILE_LOAD)
        for fn_va, expected_tag in (
            (0x63BE129C, "SET_PROFILE_SAVE"),
            (0x63BE1334, "SET_PROFILE_LOAD"),
        ):
            vm = make_lazy_vm()
            # Enable trace gate bit 0 at [[0x645abxx] + 0x32]: find GOT pointer read by 0x63be12de
            p_got = 0x645AB000
            vm.mem_map(p_got, 0x1000, u.UC_PROT_ALL)
            vm.mem_write(p_got, self.data[p_got - ORIL_BASE:p_got - ORIL_BASE + 0x1000])
            # Resolve [r4 + r3] from 0x63be12a8 / 0x63be12dc:
            r4_disp = struct.unpack_from("<I", self.data, 0x63BE131C - ORIL_BASE)[0]
            r3_off = struct.unpack_from("<I", self.data, 0x63BE1324 - ORIL_BASE)[0]
            got_slot = (0x63BE12B0 + r4_disp + r3_off) & 0xFFFFFFFF
            gate_base = struct.unpack_from("<I", self.data, got_slot - ORIL_BASE)[0]
            gp = gate_base & ~0xFFF
            if gp != p_got:
                vm.mem_map(gp, 0x1000, u.UC_PROT_ALL)
                vm.mem_write(gp, self.data[gp - ORIL_BASE:gp - ORIL_BASE + 0x1000])
            vm.mem_write(gate_base + 0x32, b"\x01")

            msg_ptr = buf_va + 0x800
            vm.mem_write(msg_ptr + 4, struct.pack("<I", 0x12345678))
            vm.mem_write(msg_ptr + 8, bytes(range(0x90)))
            sp0 = stack_va + 0x1800
            vm.reg_write(arm.UC_ARM_REG_R0, msg_ptr)
            vm.reg_write(arm.UC_ARM_REG_SP, sp0)
            vm.reg_write(arm.UC_ARM_REG_LR, sent_va | 1)
            seq_logs: list[tuple[str, int, int]] = []

            def on_seq(uc, pc, _sz, _u):
                if pc == sent_va:
                    uc.emu_stop()
                    return
                if pc == 0x63DC41E0:
                    uc.reg_write(arm.UC_ARM_REG_R0, 0xAA55)
                    uc.reg_write(arm.UC_ARM_REG_PC, uc.reg_read(arm.UC_ARM_REG_LR))
                elif pc == 0x6393FF0C:
                    seq_logs.append(
                        (
                            self._cstr(uc.reg_read(arm.UC_ARM_REG_R0)),
                            uc.reg_read(arm.UC_ARM_REG_R1),
                            uc.reg_read(arm.UC_ARM_REG_R2),
                        )
                    )
                    uc.reg_write(arm.UC_ARM_REG_R0, 0)
                    uc.reg_write(arm.UC_ARM_REG_PC, uc.reg_read(arm.UC_ARM_REG_LR))
                elif pc in (0x638F26A4, 0x63DC4332, 0x6393FF78):
                    uc.reg_write(arm.UC_ARM_REG_R0, 0)
                    uc.reg_write(arm.UC_ARM_REG_PC, uc.reg_read(arm.UC_ARM_REG_LR))

            vm.hook_add(u.UC_HOOK_CODE, on_seq)
            vm.emu_start(fn_va | 1, sent_va, count=2000)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_R0), 1)
            self.assertEqual(len(seq_logs), 1)
            self.assertIn(expected_tag, seq_logs[0][0])
            self.assertIn("[SEQID]%x", seq_logs[0][0])
            self.assertEqual((seq_logs[0][1], seq_logs[0][2]), (0xAA55, 0x12345678))

        # 5) PMV (0x637697a4): alloc failure logs [TRK]: [PMV] Stop Message Alloc Error -> 2; success -> 0
        for alloc_ok in (False, True):
            vm = make_lazy_vm()
            sp0 = stack_va + 0x1800
            vm.reg_write(arm.UC_ARM_REG_SP, sp0)
            vm.reg_write(arm.UC_ARM_REG_LR, sent_va | 1)
            pmv_logs: list[str] = []
            submitted: list[int] = []

            def on_pmv(uc, pc, _sz, _u):
                if pc == sent_va:
                    uc.emu_stop()
                    return
                if pc == 0x63763F3C:
                    out_slot = uc.reg_read(arm.UC_ARM_REG_R0)
                    if alloc_ok:
                        uc.mem_write(out_slot, struct.pack("<I", buf_va + 0x900))
                        uc.reg_write(arm.UC_ARM_REG_R0, 1)
                    else:
                        uc.reg_write(arm.UC_ARM_REG_R0, 0)
                    uc.reg_write(arm.UC_ARM_REG_PC, uc.reg_read(arm.UC_ARM_REG_LR))
                elif pc == 0x63763EB4:
                    pmv_logs.append(self._cstr(uc.reg_read(arm.UC_ARM_REG_R1)))
                    uc.reg_write(arm.UC_ARM_REG_R0, 0)
                    uc.reg_write(arm.UC_ARM_REG_PC, uc.reg_read(arm.UC_ARM_REG_LR))
                elif pc == 0x63763F6C:
                    submitted.append(uc.reg_read(arm.UC_ARM_REG_R0))
                    uc.reg_write(arm.UC_ARM_REG_R0, 0)
                    uc.reg_write(arm.UC_ARM_REG_PC, uc.reg_read(arm.UC_ARM_REG_LR))

            vm.hook_add(u.UC_HOOK_CODE, on_pmv)
            vm.emu_start(0x637697A4 | 1, sent_va, count=500)
            if not alloc_ok:
                self.assertEqual(vm.reg_read(arm.UC_ARM_REG_R0), 2)
                self.assertEqual(pmv_logs, ["[TRK]: [PMV] Stop Message Alloc Error"])
            else:
                self.assertEqual(vm.reg_read(arm.UC_ARM_REG_R0), 0)
                self.assertEqual(submitted, [buf_va + 0x900])
                self.assertEqual(bytes(vm.mem_read(buf_va + 0x900, 3)), bytes([1, 0, 8]))

        # 6) seq_panoramaParallelStitch (0x638bd9d0): stage error logs at lines 0x144 and 0x14c
        for fail_stage, exp_line, exp_sub in (
            ("yuv", 0x144, "[seq_panoramaParallelStitch]"),
            ("stitch_info", 0x14C, "setStitchImageObjectInfo"),
        ):
            vm = make_lazy_vm()
            sp0 = stack_va + 0x1800
            rec_ptr = buf_va + 0xA00
            arr_ptr = buf_va + 0xA40
            vm.mem_write(rec_ptr, struct.pack("<HHI", 2, 0, arr_ptr))
            vm.mem_write(arr_ptr, struct.pack("<HHH", 0x11, 0x22, 0x33))
            # [sp + 0x38] at entry (which becomes [sp + 0xf4] after push 36B + sub sp,#0xbc):
            # push 9 regs = 36B (0x24), sub sp,#0xbc -> 0xe0 total! So [sp_after + 0xf4] = [sp0 + 0x14]!
            vm.mem_write(sp0 + 0x14, struct.pack("<I", rec_ptr))
            vm.reg_write(arm.UC_ARM_REG_R0, 3)  # r0 - 1 = 2 > 1 -> skips 0x638ba404
            vm.reg_write(arm.UC_ARM_REG_SP, sp0)
            vm.reg_write(arm.UC_ARM_REG_LR, sent_va | 1)
            pano_logs: list[tuple[str, int, int]] = []

            def on_pano(uc, pc, _sz, _u):
                if pc == sent_va:
                    uc.emu_stop()
                    return
                if pc == 0x63D2B7C2:
                    rc = 0xDEAD if fail_stage == "yuv" else 0
                    uc.reg_write(arm.UC_ARM_REG_R0, rc)
                    uc.reg_write(arm.UC_ARM_REG_PC, uc.reg_read(arm.UC_ARM_REG_LR))
                elif pc == 0x638BCB38:
                    rc = 0xBEEF if fail_stage == "stitch_info" else 0
                    uc.reg_write(arm.UC_ARM_REG_R0, rc)
                    uc.reg_write(arm.UC_ARM_REG_PC, uc.reg_read(arm.UC_ARM_REG_LR))
                elif pc == 0x638BB910:
                    pano_logs.append(
                        (
                            self._cstr(uc.reg_read(arm.UC_ARM_REG_R0)),
                            uc.reg_read(arm.UC_ARM_REG_R1),
                            uc.reg_read(arm.UC_ARM_REG_R3),
                        )
                    )
                    uc.emu_stop()

            vm.hook_add(u.UC_HOOK_CODE, on_pano)
            vm.emu_start(0x638BD9D0 | 1, sent_va, count=1000)
            self.assertEqual(len(pano_logs), 1)
            self.assertIn(exp_sub, pano_logs[0][0])
            self.assertEqual(pano_logs[0][2], exp_line)


if __name__ == "__main__":
    unittest.main()
