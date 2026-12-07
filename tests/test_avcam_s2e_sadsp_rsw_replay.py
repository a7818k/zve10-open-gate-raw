"""Bounded Unicorn original-code contract replays for S2E SA DSP, ABB RSW and PNLEVF (E6000).

Offline CI executes deterministic Thumb-2 synthetic fixtures verifying the
multi-core MMIO selector/RMW harness and the one-hot guarded routing-switch
verifier without requiring proprietary firmware bytes. When the locally
unpacked ILCE-6400 v2.00 ``av-cam.bin`` image is present, the full original-code
Unicorn replay suite also runs with zero synthesized callee returns.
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
        UC_ARM_REG_R4,
        UC_ARM_REG_R5,
        UC_ARM_REG_R6,
        UC_ARM_REG_R7,
        UC_ARM_REG_R8,
        UC_ARM_REG_R9,
        UC_ARM_REG_SP,
    )
    HAVE_UNICORN = True
except ImportError:  # pragma: no cover
    HAVE_UNICORN = False

ROOT = Path(__file__).resolve().parents[1]
BASE = 0x635C6000
IMAGE_SIZE = 16_674_456
IMAGE_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"

SA_DSP_CORE_BASES = {
    0: 0xF34A0000,
    1: 0xF34B0000,
    2: 0xF34C0000,
    3: 0xF35C0000,
    4: 0xF35D0000,
    5: 0xF34A0000,
}

SA_DSP_ACCESSORS: tuple[tuple[int, str, int, int, int], ...] = (
    # (entry_va, kind, reg_offset, bit_lsb, bit_width)
    # kind in: 'rmw', 'write', 'read32', 'read8', 'read_idx', 'write_idx'
    (0x63A6C804, "rmw", 0x000, 0, 1),
    (0x63A6C848, "read1", 0x004, 0, 1),
    (0x63A6C888, "rmw", 0x004, 0, 1),
    (0x63A6C8CC, "write", 0x008, 0, 32),
    (0x63A6C908, "rmw", 0x00C, 0, 8),
    (0x63A6C97C, "rmw", 0x00C, 16, 8),
    (0x63A6C9F0, "write", 0x00C, 0, 32),
    (0x63A6CA2C, "rmw", 0x01C, 0, 2),
    (0x63A6CA70, "write", 0x030, 0, 32),
    (0x63A6CAAC, "read8", 0x080, 0, 8),
    (0x63A6CAEC, "read32", 0x084, 0, 32),
    (0x63A6CB2C, "read32", 0x088, 0, 32),
    (0x63A6CB6C, "read_idx", 0x0F0, 0, 32),
    (0x63A6CBB0, "read8", 0x100, 0, 8),
    (0x63A6CBF0, "read8", 0x104, 0, 8),
    (0x63A6CC30, "rmw", 0x104, 0, 8),
    (0x63A6CC74, "read8", 0x108, 0, 8),
    (0x63A6CCB4, "rmw", 0x108, 0, 8),
    (0x63A6CCF8, "read_idx", 0x110, 0, 32),
    (0x63A6CD3C, "write_idx", 0x110, 0, 32),
    (0x63A6CD84, "read_idx", 0x120, 0, 32),
    (0x63A6CDC8, "read8", 0x140, 0, 8),
    (0x63A6CE08, "read8", 0x144, 0, 8),
    (0x63A6CE48, "rmw", 0x144, 0, 8),
    (0x63A6CE8C, "read8", 0x148, 0, 8),
    (0x63A6CECC, "rmw", 0x148, 0, 8),
    (0x63A6CF10, "read_idx", 0x150, 0, 32),
    (0x63A6CF54, "write_idx", 0x150, 0, 32),
    (0x63A6CF9C, "read_idx", 0x160, 0, 32),
    (0x63A6CFE0, "read32", 0x180, 0, 32),
    (0x63A6D020, "read8", 0x200, 0, 8),
    (0x63A6D060, "read8", 0x204, 0, 8),
    (0x63A6D0A0, "rmw", 0x204, 0, 8),
    (0x63A6D0E4, "read8", 0x208, 0, 8),
    (0x63A6D124, "rmw", 0x208, 0, 8),
    (0x63A6D168, "read_idx", 0x210, 0, 32),
    (0x63A6D1AC, "write_idx", 0x210, 0, 32),
    (0x63A6D1F4, "read_idx", 0x220, 0, 32),
    (0x63A6D238, "read32", 0x280, 0, 32),
)

RSW_STUBS: tuple[tuple[int, int], ...] = (
    (0x639E9334, 0x200),
    (0x639E9340, 0x300),
    (0x639E934C, 0x100),
    (0x639E9358, 0x104),
    (0x639E9364, 0x108),
    (0x639E9370, 0x10C),
    (0x639E937C, 0x110),
    (0x639E9388, 0x114),
    (0x639E9394, 0x118),
    (0x639E93A0, 0x600),
    (0x639E93AC, 0x604),
    (0x639E93B8, 0x608),
    (0x639E93C4, 0x60C),
    (0x639E93D0, 0x610),
    (0x639E93DC, 0x614),
    (0x639E9420, 0x700),
    (0x639E942C, 0x704),
    (0x639E9438, 0x708),
    (0x639E9444, 0x900),
    (0x639E9450, 0x580),
    (0x639E945C, 0x480),
)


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
        if mn in ("b", "b.w"):
            tgt = int(op.lstrip("#"), 0)
            if start <= tgt < limit_end:
                work.append(tgt)
            continue
        if mn.startswith("b") and mn not in ("bfi", "bic", "bic.w", "bkpt", "bl", "blx"):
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
class SyntheticS2EReplayFixtureTests(unittest.TestCase):
    """Offline CI tests using synthetic Thumb-2 fixtures (no firmware required)."""

    def test_synthetic_core_selector_rmw_and_guarded_route_fixture(self) -> None:
        # Synthetic Thumb-2 core selector:
        # r0 == 1 -> 0xF34B0000, else 0xF34A0000; RMW bit 0 of +0x00 from r1; bx lr
        #   2801      cmp r0, #1
        #   d001      beq +2 (to ldr r2, [pc, #8])
        #   4a01      ldr r2, [pc, #4]   -> lit0 (0xF34A0000)
        #   e000      b   +0             -> body
        #   4a01      ldr r2, [pc, #4]   -> lit1 (0xF34B0000)
        # body (+0x0a):
        #   6813      ldr r3, [r2, #0]
        #   f361 0300 bfi r3, r1, #0, #1
        #   6013      str r3, [r2, #0]
        #   4770      bx  lr
        #   bf00      nop (align4)
        # lit0 (+0x18): 0xF34A0000
        # lit1 (+0x1c): 0xF34B0000
        code_base = 0x08000000
        stack = 0x10000000
        sentinel = 0x0E000000
        fixture = (
            bytes.fromhex("012801d0034a00e0034a136861f3000313607047")
            + struct.pack("<II", 0xF34A0000, 0xF34B0000)
        )
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        vm.mem_map(code_base, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(code_base, fixture)
        for p in (0xF34A0000, 0xF34B0000, stack):
            vm.mem_map(p, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)

        executed: set[int] = set()
        vm.hook_add(u.UC_HOOK_CODE, lambda _uc, pc, _sz, _ud: executed.add(pc))

        for core, expected_page in ((0, 0xF34A0000), (1, 0xF34B0000), (2, 0xF34A0000)):
            for init_val, bit_arg, want in (
                (0xFFFFFFFE, 1, 0xFFFFFFFF),
                (0xFFFFFFFF, 0, 0xFFFFFFFE),
            ):
                vm.mem_write(0xF34A0000, struct.pack("<I", 0xAAAAAAAA))
                vm.mem_write(0xF34B0000, struct.pack("<I", 0xBBBBBBBB))
                vm.mem_write(expected_page, struct.pack("<I", init_val))
                vm.reg_write(UC_ARM_REG_R0, core)
                vm.reg_write(UC_ARM_REG_R1, bit_arg)
                vm.reg_write(UC_ARM_REG_SP, stack + 0x800)
                vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
                with self.assertRaises(u.UcError):
                    vm.emu_start(code_base | 1, 0, count=20)
                self.assertEqual(vm.reg_read(UC_ARM_REG_PC), sentinel)
                got = struct.unpack("<I", bytes(vm.mem_read(expected_page, 4)))[0]
                self.assertEqual(got, want)

        # Every instruction of both branches ran
        self.assertEqual(
            sorted(executed),
            [code_base + off for off in (0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x10, 0x12)],
        )

    def test_live_mmio_rsw_record_matches_packed_bit12_layout(self) -> None:
        live_path = ROOT / "docs" / "avcam-map" / "live-mmio-msc.jsonl"
        rows = [json.loads(line) for line in live_path.read_text(encoding="utf-8").splitlines()]
        rsw = next(r for r in rows if r["page"] == "0xf3428000")
        self.assertEqual(rsw["nonzero_words"], {"0x000": "0x00001000"})


@unittest.skipUnless(
    HAVE_UNICORN and HAVE_CAPSTONE and _find_avcam_bin() is not None,
    "local ILCE-6400 v2.00 av-cam.bin or unicorn/capstone is not available",
)
class RealImageS2EReplayTests(unittest.TestCase):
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

    def test_sa_dsp_39_accessors_and_5core_id_verifier(self) -> None:
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        stack = 0x10000000
        sentinel = 0x0E000000

        for page in range(0x63A6C000, 0x63A71000, 0x1000):
            vm.mem_map(page, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
            vm.mem_write(page, self.data[page - BASE:page - BASE + 0x1000])
        for page in (0x63F5F000, 0x645AB000):
            vm.mem_map(page, 0x1000, u.UC_PROT_READ)
            vm.mem_write(page, self.data[page - BASE:page - BASE + 0x1000])
        for rw_page in (0x643A0000, 0x644D2000):
            vm.mem_map(rw_page, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
            vm.mem_write(rw_page, self.data[rw_page - BASE:rw_page - BASE + 0x1000])
        for mmio_page in (
            0xF34A0000,
            0xF34B0000,
            0xF34C0000,
            0xF35C0000,
            0xF35D0000,
            0xF3400000,
        ):
            vm.mem_map(mmio_page, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(stack, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)

        executed: set[int] = set()
        vm.hook_add(u.UC_HOOK_CODE, lambda _uc, pc, _sz, _ud: executed.add(pc))

        for fn, kind, reg_off, lsb, width in SA_DSP_ACCESSORS:
            mask = ((1 << width) - 1) << lsb
            for core, bc in SA_DSP_CORE_BASES.items():
                for init_word in (0x00000000, 0xFFFFFFFF):
                    vm.mem_write(bc, struct.pack("<I", init_word) * 0x100)
                    for arg1 in (0, 1, 2, 3, 4, 0x5A):
                        arg2 = 0xA5C35AC3
                        if kind == "read_idx":
                            target_addr = bc + reg_off + 4 * (arg1 & 3)
                            sentinel_word = (0x11223300 | (arg1 & 0xFF)) ^ (core << 24)
                            vm.mem_write(target_addr, struct.pack("<I", sentinel_word))
                        elif kind in ("read32", "read8", "read1"):
                            target_addr = bc + reg_off
                            sentinel_word = 0x89ABCDE0 | (core & 1)
                            vm.mem_write(target_addr, struct.pack("<I", sentinel_word))

                        vm.reg_write(UC_ARM_REG_R0, core)
                        vm.reg_write(UC_ARM_REG_R1, arg1)
                        vm.reg_write(UC_ARM_REG_R2, arg2)
                        vm.reg_write(UC_ARM_REG_SP, stack + 0x1800)
                        vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
                        with self.assertRaises(u.UcError):
                            vm.emu_start(fn | 1, 0, count=64)
                        self.assertEqual(vm.reg_read(UC_ARM_REG_PC), sentinel)
                        self.assertEqual(vm.reg_read(UC_ARM_REG_SP), stack + 0x1800)

                        r0_out = vm.reg_read(UC_ARM_REG_R0)
                        if kind == "rmw":
                            got = struct.unpack("<I", bytes(vm.mem_read(bc + reg_off, 4)))[0]
                            ins_bits = ((arg1 & ((1 << width) - 1)) << lsb) & 0xFFFFFFFF
                            want = (init_word & (~mask & 0xFFFFFFFF)) | ins_bits
                            self.assertEqual(got, want)
                        elif kind == "write":
                            got = struct.unpack("<I", bytes(vm.mem_read(bc + reg_off, 4)))[0]
                            self.assertEqual(got, arg1)
                        elif kind == "write_idx":
                            target_addr = bc + reg_off + 4 * (arg1 & 3)
                            got = struct.unpack("<I", bytes(vm.mem_read(target_addr, 4)))[0]
                            self.assertEqual(got, arg2)
                        elif kind == "read32":
                            self.assertEqual(r0_out, sentinel_word)
                        elif kind == "read8":
                            self.assertEqual(r0_out, sentinel_word & 0xFF)
                        elif kind == "read1":
                            self.assertEqual(r0_out, sentinel_word & 0x1)
                        elif kind == "read_idx":
                            self.assertEqual(r0_out, sentinel_word)

        expected_acc_insns: set[int] = set()
        starts = [row[0] for row in SA_DSP_ACCESSORS]
        for idx_i, s_va in enumerate(starts):
            nxt = starts[idx_i + 1] if idx_i + 1 < len(starts) else 0x63A6D278
            expected_acc_insns |= _decode_thumb_cfg(self.md, self.data, BASE, s_va, nxt)
        self.assertEqual(len(expected_acc_insns), 890)
        self.assertEqual(expected_acc_insns - executed, set())

        # Now replay 5-core ID verifier 0x63a6fdcc across all-match + per-core mismatch
        core_ids = {
            0xF34A0000: b"ZMA0V1.0SA5_V1.0",
            0xF34B0000: b"ZMA1V1.0SA5_V1.0",
            0xF34C0000: b"SA0_V1.0SA5_V1.0",
            0xF35C0000: b"SA1_V1.0SA5_V1.0",
            0xF35D0000: b"SA1_V1.0SA5_V1.0",
        }
        status_byte_va = 0x644D27D4
        for bad_page, bad_idx, want_flag in (
            (None, 0, 0),
            (0xF34A0000, 0, 1),
            (0xF34B0000, 3, 1),
            (0xF34C0000, 7, 1),
            (0xF35C0000, 12, 1),
            (0xF35D0000, 15, 1),
        ):
            for p_addr, id_bytes in core_ids.items():
                payload = bytearray(id_bytes)
                if p_addr == bad_page:
                    payload[bad_idx] ^= 0xFF
                vm.mem_write(p_addr + 0x0F0, bytes(payload))
            vm.mem_write(status_byte_va, b"\xaa")
            vm.reg_write(UC_ARM_REG_SP, stack + 0x1800)
            vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
            with self.assertRaises(u.UcError):
                vm.emu_start(0x63A6FDCC | 1, 0, count=2000)
            self.assertEqual(vm.reg_read(UC_ARM_REG_PC), sentinel)
            self.assertEqual(vm.mem_read(status_byte_va, 1)[0], want_flag)

        expected_id_insns = _decode_thumb_cfg(self.md, self.data, BASE, 0x63A6FDCC, 0x63A6FFE4)
        self.assertEqual(expected_id_insns - executed, set())

    def test_abb_rsw_0xf3428000_and_2e_spans_full_original_replay(self) -> None:
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        stack = 0x10000000
        sentinel = 0x0E000000
        priv = 0x20000000
        rsw_page = 0xF3428000
        log_stub = 0x63C154F4

        code_pages = {
            0x639E9000,
            0x63C15000,
            0x63D63000,
            0x63E2B000,
            0x63E2C000,
            0x63E2D000,
            0x63E2E000,
            0x63E2F000,
            0x63F55000,
            0x64554000,
            0x645A6000,
            0x645AC000,
        }
        for page in sorted(code_pages):
            prot = u.UC_PROT_ALL if page == 0x645A6000 else (u.UC_PROT_READ | u.UC_PROT_EXEC)
            vm.mem_map(page, 0x1000, prot)
            vm.mem_write(page, self.data[page - BASE:page - BASE + 0x1000])
        for rw_page in (rsw_page, stack, priv, priv + 0x1000, priv + 0x2000):
            vm.mem_map(rw_page, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)

        executed: set[int] = set()
        log_calls: list[tuple[int, int, int, int]] = []

        def on_code(_uc: u.Uc, pc: int, _sz: int, _ud: object) -> None:
            executed.add(pc)
            if pc == log_stub:
                log_calls.append(
                    (
                        vm.reg_read(UC_ARM_REG_R0),
                        vm.reg_read(UC_ARM_REG_R1),
                        vm.reg_read(UC_ARM_REG_R2),
                        vm.reg_read(UC_ARM_REG_R3),
                    )
                )

        vm.hook_add(u.UC_HOOK_CODE, on_code)

        def call(entry: int, r0: int = 0) -> int:
            vm.reg_write(UC_ARM_REG_R0, r0)
            vm.reg_write(UC_ARM_REG_SP, stack + 0x800)
            vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
            with self.assertRaises(u.UcError):
                vm.emu_start(entry | 1, 0, count=8000)
            self.assertEqual(vm.reg_read(UC_ARM_REG_PC), sentinel)
            self.assertEqual(vm.reg_read(UC_ARM_REG_SP), stack + 0x800)
            return vm.reg_read(UC_ARM_REG_R0)

        # 1) All 21 per-register stubs 0x639e9334..0x639e945c
        for stub_va, reg_off in RSW_STUBS:
            val = 0x13570000 | reg_off
            call(stub_va, val)
            got = struct.unpack("<I", bytes(vm.mem_read(rsw_page + reg_off, 4)))[0]
            self.assertEqual(got, val)

        # 2) 0x639e92f0 -> 0x63d635fe -> 0x639e93e8 (+0x000 packer) matching live-mmio 0x00001000
        vm.mem_write(rsw_page, struct.pack("<I", 0x00000000))
        vm.mem_write(priv + 0x2CC, bytes([0, 0, 0, 0, 1]))
        self.assertEqual(call(0x639E92F0, priv), 0)
        self.assertEqual(
            struct.unpack("<I", bytes(vm.mem_read(rsw_page, 4)))[0],
            0x00001000,
        )
        # Second run testing all 5 bitfields of +0x000 while preserving unrelated bits
        vm.mem_write(rsw_page, struct.pack("<I", 0xFFFFECAC))
        vm.mem_write(priv + 0x2CC, bytes([3, 2, 1, 0, 1]))
        self.assertEqual(call(0x639E92F0, priv), 0)
        self.assertEqual(
            struct.unpack("<I", bytes(vm.mem_read(rsw_page, 4)))[0],
            0xFFFFFDAF,
        )
        # Third run of 0x639e92f0 with no matching 0x0069021d entry in table (covers loop exit)
        vm.mem_write(priv + 0x1000, b"\x00" * 0x1BF0)
        vm.mem_write(0x645A65F0, struct.pack("<I", priv + 0x1000))
        vm.mem_write(rsw_page, struct.pack("<I", 0xCAFEBABE))
        self.assertEqual(call(0x639E92F0, priv), 0)
        self.assertEqual(
            struct.unpack("<I", bytes(vm.mem_read(rsw_page, 4)))[0],
            0xCAFEBABE,
        )

        # 3) Preset applier 0x639e92b4(0) and 0x639e92b4(1), plus clear-all 0x63d63504
        log_calls.clear()
        self.assertEqual(call(0x639E92B4, 0), 0)
        self.assertEqual(log_calls, [])
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(rsw_page + 0x108, 4)))[0], 0)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(rsw_page + 0x10C, 4)))[0], 1)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(rsw_page + 0x900, 4)))[0], 1)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(rsw_page + 0x800, 4)))[0], 1 << 0)

        self.assertEqual(call(0x639E92B4, 1), 0)
        self.assertEqual(log_calls, [])
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(rsw_page + 0x108, 4)))[0], 1)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(rsw_page + 0x808, 4)))[0], 1 << 11)

        self.assertEqual(call(0x63D63504, 0), 0)
        for idx_o in range(27):
            self.assertEqual(
                struct.unpack("<I", bytes(vm.mem_read(rsw_page + 0x800 + 4 * idx_o, 4)))[0],
                0,
            )

        # 4) Guard rejection path in 0x639e9468 (output 0 guard is 0x04284803 -> bit 2 is invalid)
        bad_routes = bytearray([0xFF] * 27)
        bad_routes[0] = 2  # disallowed bit
        bad_routes[1] = 1  # allowed bit in 0x01409002
        vm.mem_write(priv, bytes(bad_routes))
        log_calls.clear()
        self.assertEqual(call(0x639E9468, priv), 1)
        self.assertEqual(len(log_calls), 1)
        self.assertEqual(log_calls[0][:3], (0x63F5580B, 0xF3428800, 0x04284803))
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(rsw_page + 0x800, 4)))[0], 0)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(rsw_page + 0x804, 4)))[0], 2)

        # 5) Second leaf 0x639e94e4 inside index span 0x639e94c8..0x639e94fc
        call(0x639E94E4, priv + 0x80)
        self.assertEqual(
            struct.unpack("<I", bytes(vm.mem_read(priv + 0x80, 4)))[0],
            0x644FF1E8,
        )

        # Assert 100% instruction coverage across all three 2E RSW index spans!
        exp_rsw: set[int] = set()
        exp_rsw |= _decode_thumb_cfg(self.md, self.data, BASE, 0x639E92F0, 0x639E9328)
        for stub_va, _ in RSW_STUBS:
            exp_rsw |= _decode_thumb_cfg(self.md, self.data, BASE, stub_va, stub_va + 8)
        exp_rsw |= _decode_thumb_cfg(self.md, self.data, BASE, 0x639E93E8, 0x639E941C)
        exp_rsw |= _decode_thumb_cfg(self.md, self.data, BASE, 0x639E9468, 0x639E94BA)
        exp_rsw |= _decode_thumb_cfg(self.md, self.data, BASE, 0x639E94C8, 0x639E94E0)
        exp_rsw |= _decode_thumb_cfg(self.md, self.data, BASE, 0x639E94E4, 0x639E94F2)
        self.assertEqual(exp_rsw - executed, set())

    def test_pnlevf_dispatcher_span_0x63a9ecdc_full_original_replay(self) -> None:
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        stack = 0x10000000
        sentinel = 0x0E000000
        stop_pc = 0x0F000000
        log_stub = 0x63C154F4

        for page in (0x63A9E000, 0x63C15000, 0x63F69000):
            vm.mem_map(page, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
            vm.mem_write(page, self.data[page - BASE:page - BASE + 0x1000])
        vm.mem_map(0x64499000, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_write(0x6449954E, bytes(range(128)))
        vm.mem_map(stack, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)

        executed: set[int] = set()
        stops: list[tuple[int, int, int, int]] = []
        logs: list[tuple[int, int, int]] = []
        tail_targets = {0x63A9EBE8, 0x63A9EA9C}

        def on_code(_uc: u.Uc, pc: int, _sz: int, _ud: object) -> None:
            if pc in tail_targets:
                stops.append(
                    (
                        pc,
                        vm.reg_read(UC_ARM_REG_R0),
                        vm.reg_read(UC_ARM_REG_R1),
                        vm.reg_read(UC_ARM_REG_R2),
                    )
                )
                vm.reg_write(UC_ARM_REG_PC, stop_pc | 1)
                return
            executed.add(pc)
            if pc == log_stub:
                logs.append(
                    (
                        vm.reg_read(UC_ARM_REG_R0),
                        vm.reg_read(UC_ARM_REG_R1),
                        vm.reg_read(UC_ARM_REG_R2),
                    )
                )

        vm.hook_add(u.UC_HOOK_CODE, on_code)

        for mode, a1, a2 in ((0, 0x12, 0x34), (1, 0x56, 0x78), (2, 0x9A, 0xBC), (3, 0xDE, 0xF0)):
            stops.clear()
            logs.clear()
            vm.reg_write(UC_ARM_REG_R0, mode)
            vm.reg_write(UC_ARM_REG_R1, a1)
            vm.reg_write(UC_ARM_REG_R2, a2)
            vm.reg_write(UC_ARM_REG_SP, stack + 0x800)
            vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
            with self.assertRaises(u.UcError):
                vm.emu_start(0x63A9ECD8 | 1, 0, count=2000)
            self.assertEqual(bytes(vm.mem_read(0x644995E1, 2)), bytes([a1, a2]))
            if mode == 0:
                self.assertEqual(stops, [(0x63A9EBE8, 0x644992E8, 2, 0x644995E1)])
            elif mode == 1:
                self.assertEqual(stops, [(0x63A9EA9C, 0x644995EA, 2, 0x644995E1)])
            elif mode == 2:
                self.assertEqual(len(logs), 128)
                self.assertEqual(logs[0], (0x63F69C69, 0, 0))
                self.assertEqual(logs[127], (0x63F69C69, 127, 127))
                self.assertEqual(vm.reg_read(UC_ARM_REG_R0), 0)
            else:
                self.assertEqual(vm.reg_read(UC_ARM_REG_R0), mode)

        exp_pnlevf = _decode_thumb_cfg(self.md, self.data, BASE, 0x63A9ECD8, 0x63A9ED20)
        self.assertEqual(exp_pnlevf - executed, set())


if __name__ == "__main__":
    unittest.main()
