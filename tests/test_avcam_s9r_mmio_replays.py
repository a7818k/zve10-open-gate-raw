"""Unicorn original-code replays for Shard 9R MMIO pages (0xf3c30000, 0xf50a0000,
0xf50b0000, 0xf50c0000) and the PowerStatus (0x410a) LiroSeq writer/checker (E7002).

Offline CI runs the shard-metadata assertions unconditionally; image-backed
Unicorn replays execute automatically whenever the locally unpacked ILCE-6400
v2.00 ``av-cam.bin`` (SHA-256 ``90d515cf...``) is available.
"""
from __future__ import annotations

import hashlib
from itertools import product
import json
import os
from pathlib import Path
import struct
import unittest

try:
    import unicorn as u
    from unicorn import arm_const as arm
    HAVE_UNICORN = True
except ImportError:  # pragma: no cover
    HAVE_UNICORN = False

ROOT = Path(__file__).resolve().parents[1]
BASE = 0x635C6000
CODE_START = 0x635C6044
CODE_END = 0x63DD6000
EXPECTED_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
EXPECTED_SIZE = 16_674_456


def _find_avcam_bin() -> Path | None:
    env_path = os.environ.get("AVCAM_BIN")
    if env_path is not None:
        p = Path(env_path)
        if p.is_file() and p.stat().st_size == EXPECTED_SIZE and hashlib.sha256(p.read_bytes()).hexdigest() == EXPECTED_SHA:
            return p
        return None
    candidates: list[Path] = []
    for base_dir in (ROOT, *ROOT.parents):
        candidates.extend((
            base_dir / "artifacts/qemu-a6400/capture-20261117/run/av-cam.bin",
            base_dir / "firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin",
            base_dir / "firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin",
        ))
    main_repo = Path(r"C:\Users\scosmiuc\OneDrive - Microsoft\Documents\VSCode Repos\sony-a6400-research")
    candidates.append(main_repo / "firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin")
    for path in candidates:
        if path.is_file() and path.stat().st_size == EXPECTED_SIZE:
            data = path.read_bytes()
            if hashlib.sha256(data).hexdigest() == EXPECTED_SHA:
                return path
    return None


AVCAM_PATH = _find_avcam_bin()


class ShardMetadataE7002Tests(unittest.TestCase):
    """Offline checks that need no firmware image."""

    def test_s9r_e7002_items_are_spec_ready_and_cited(self) -> None:
        s9r_path = ROOT / "docs" / "avcam-map" / "shards" / "S9R_residue.json"
        s9r = json.loads(s9r_path.read_text(encoding="utf-8"))
        mmio_by_page = {m["page"]: m for m in s9r["items"]["mmio"]}
        for page in ("0xf3c30000", "0xf50a0000", "0xf50b0000", "0xf50c0000"):
            self.assertEqual(mmio_by_page[page]["state"], "SPEC_READY", page)
            self.assertIn("E7002", mmio_by_page[page]["notes"], page)
        tags_by_name = {t["tag"]: t for t in s9r["items"]["tags"]}
        self.assertEqual(tags_by_name["PowerStatus"]["state"], "SPEC_READY")
        self.assertIn("E7002", tags_by_name["PowerStatus"]["notes"])


@unittest.skipUnless(HAVE_UNICORN and AVCAM_PATH is not None,
                     "requires unicorn and local ILCE-6400 v2.00 av-cam.bin")
class S9RMmioAndPowerStatusReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        assert AVCAM_PATH is not None
        cls.image = AVCAM_PATH.read_bytes()

    def test_whole_image_pc_relative_ldr_and_movt_exhaustiveness(self) -> None:
        img = self.image
        target_pages = {0xF3C30000, 0xF50A0000, 0xF50B0000, 0xF50C0000}
        target_hi16 = {p >> 16 for p in target_pages}
        ldr_hits: dict[int, list[tuple[int, int]]] = {p: [] for p in target_pages}
        movt_hits: list[tuple[int, int]] = []

        end_off = CODE_END - BASE
        for pos in range(CODE_START - BASE, end_off, 2):
            va = BASE + pos
            hw0 = struct.unpack_from("<H", img, pos)[0]
            if (hw0 & 0xF800) == 0x4800:
                tva = ((va + 4) & ~3) + (hw0 & 0xFF) * 4
                if tva <= len(img) + BASE - 4:
                    w = struct.unpack_from("<I", img, tva - BASE)[0]
                    p = w & 0xFFFFF000
                    if p in target_pages:
                        ldr_hits[p].append((va, tva))
            if pos + 4 <= end_off:
                hw1 = struct.unpack_from("<H", img, pos + 2)[0]
                if hw0 in (0xF8DF, 0xF85F):
                    imm = hw1 & 0xFFF
                    bpc = (va + 4) & ~3
                    tva = bpc + imm if hw0 == 0xF8DF else bpc - imm
                    if BASE <= tva <= BASE + len(img) - 4:
                        w = struct.unpack_from("<I", img, tva - BASE)[0]
                        p = w & 0xFFFFF000
                        if p in target_pages:
                            ldr_hits[p].append((va, tva))
                if (hw0 & 0xFBF0) == 0xF2C0 and (hw1 & 0x8000) == 0:
                    hi16 = ((hw0 & 0xF) << 12) | (((hw0 >> 10) & 1) << 11) | (((hw1 >> 12) & 7) << 8) | (hw1 & 0xFF)
                    if hi16 in target_hi16:
                        # Exclude second halfword of a 32-bit BL at va - 2
                        prev = struct.unpack_from("<H", img, pos - 2)[0]
                        if not ((prev & 0xF800) == 0xF000):
                            movt_hits.append((va, hi16))

        self.assertEqual(movt_hits, [])
        # Every 0xf3c30000 load is inside 0x63763164..0x637634fc except the push.w register-mask halfword 0x4ff0 at 0x63bbb922
        outside_f3c3 = [(va, tva) for va, tva in ldr_hits[0xF3C30000] if not (0x63763164 <= va <= 0x637634FC)]
        self.assertEqual(outside_f3c3, [(0x63BBB922, 0x63BBBCE4)])
        self.assertEqual(img[0x63BBB920 - BASE:0x63BBB924 - BASE], bytes.fromhex("2de9f04f"))
        # Every real 0xf50a/b/c0000 load is inside 0x63a77fa0..0x63a78474
        for page in (0xF50A0000, 0xF50B0000, 0xF50C0000):
            for va, tva in ldr_hits[page]:
                if 0x63A77FA0 <= va <= 0x63A78474:
                    continue
                # Any other raw halfword hit must target non-pool instruction bytes (not loaded from reachable prologue)
                self.fail(f"Unexpected LDR candidate at {va:#x} -> {tva:#x} for {page:#x}")

    def test_f3c30000_all_17_leaf_accessors_in_unicorn(self) -> None:
        img = self.image
        stack, sent, mmio = 0x10000000, 0x10002000, 0xF3C30000
        code_page = 0x63763000
        executed: set[int] = set()

        def run_leaf(entry: int, r0: int = 0, r1: int = 0, r2: int = 0,
                     init_regs: dict[int, int] | None = None) -> tuple[int, list[tuple[str, int, int]]]:
            vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
            vm.mem_map(code_page, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
            vm.mem_write(code_page, img[code_page - BASE:code_page - BASE + 0x1000])
            vm.mem_map(mmio, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
            for off, val in (init_regs or {}).items():
                vm.mem_write(mmio + off, struct.pack("<I", val))
            vm.mem_map(stack, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
            vm.mem_map(sent, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
            vm.reg_write(arm.UC_ARM_REG_R0, r0)
            vm.reg_write(arm.UC_ARM_REG_R1, r1)
            vm.reg_write(arm.UC_ARM_REG_R2, r2)
            vm.reg_write(arm.UC_ARM_REG_SP, stack + 0x800)
            vm.reg_write(arm.UC_ARM_REG_LR, sent | 1)
            events: list[tuple[str, int, int]] = []

            def on_code(_vm, pc, _sz, _u):
                if pc == sent:
                    _vm.emu_stop()
                else:
                    self.assertTrue(0x63763164 <= pc < 0x63763500, hex(pc))
                    executed.add(pc)

            def on_mem(_vm, acc, addr, sz, val, _u):
                if mmio <= addr < mmio + 0x1000:
                    self.assertEqual(sz, 4)
                    if acc == u.UC_MEM_WRITE:
                        events.append(("W", addr - mmio, val & 0xFFFFFFFF))
                    else:
                        cur = struct.unpack("<I", bytes(_vm.mem_read(addr, 4)))[0]
                        events.append(("R", addr - mmio, cur))

            vm.hook_add(u.UC_HOOK_CODE, on_code)
            vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, on_mem)
            vm.emu_start(entry | 1, sent, count=64)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), sent)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_SP), stack + 0x800)
            return vm.reg_read(arm.UC_ARM_REG_R0), events

        # Direct scalar setters/getters
        self.assertEqual(run_leaf(0x63763164, r0=0x11223344)[1], [("W", 0xE4, 0x11223344)])
        self.assertEqual(run_leaf(0x63763170, r0=0x55667788)[1], [("W", 0xE8, 0x55667788)])
        self.assertEqual(run_leaf(0x6376317C)[1], [("W", 0xEC, 1)])
        self.assertEqual(run_leaf(0x6376318C)[1], [("W", 0xEC, 0)])
        self.assertEqual(run_leaf(0x6376319C, init_regs={0xE0: 0xCAFEBABE}),
                         (0xCAFEBABE, [("R", 0xE0, 0xCAFEBABE)]))
        self.assertEqual(run_leaf(0x63763348, r0=0xDEADBEEF)[1], [("W", 0x08, 0xDEADBEEF)])
        self.assertEqual(run_leaf(0x63763370, init_regs={0x04: 0x01020304}),
                         (0x01020304, [("R", 0x04, 0x01020304)]))
        self.assertEqual(run_leaf(0x637634D0)[1], [("W", 0x100, 0), ("W", 0xF8, 0x3FF)])
        self.assertEqual(run_leaf(0x637634E8, init_regs={0xF4: 0x89ABCDEF}),
                         (0x89ABCDEF, [("R", 0xF4, 0x89ABCDEF)]))
        self.assertEqual(run_leaf(0x637634F4, r0=0x13579BDF)[1], [("W", 0xFC, 0x13579BDF)])

        # Complementary bitmask RMW pairs on +0x0c and +0x10
        for bit in (0, 1, 7, 15, 31):
            mask = 1 << bit
            _, ev1 = run_leaf(0x6376332C, r0=bit, init_regs={0x0C: 0xFFFFFFFF, 0x10: 0})
            self.assertEqual(ev1, [("R", 0x0C, 0xFFFFFFFF), ("W", 0x0C, 0xFFFFFFFF ^ mask),
                                   ("R", 0x10, 0), ("W", 0x10, mask)])
            _, ev2 = run_leaf(0x63763354, r0=bit, init_regs={0x0C: 0, 0x10: 0xFFFFFFFF})
            self.assertEqual(ev2, [("R", 0x0C, 0), ("W", 0x0C, mask),
                                   ("R", 0x10, 0xFFFFFFFF), ("W", 0x10, 0xFFFFFFFF ^ mask)])

        # 8-channel setter +0x40..+0x5c (0x637631a8) and getter +0x20..+0x3c (0x6376337c)
        for ch in range(8):
            self.assertEqual(run_leaf(0x637631A8, r0=ch, r1=0xA000 + ch)[1],
                             [("W", 0x40 + 4 * ch, 0xA000 + ch)])
            self.assertEqual(run_leaf(0x6376337C, r0=ch, init_regs={0x20 + 4 * ch: 0xB000 + ch}),
                             (0xB000 + ch, [("R", 0x20 + 4 * ch, 0xB000 + ch)]))
        for oob in (8, 9, 0xFF, 0xFFFFFFFF):
            self.assertEqual(run_leaf(0x637631A8, r0=oob, r1=0x9999)[1], [])
            self.assertEqual(run_leaf(0x6376337C, r0=oob), (0, []))

        # 32-channel setter +0x60..+0xdc (0x637631ec)
        for ch in range(32):
            self.assertEqual(run_leaf(0x637631EC, r0=ch, r1=0xC000 + ch)[1],
                             [("W", 0x60 + 4 * ch, 0xC000 + ch)])
        for oob in (32, 33, 0x80000000, 0xFFFFFFFF):
            self.assertEqual(run_leaf(0x637631EC, r0=oob, r1=0x9999)[1], [])

        # 10-channel paired setter +0x110..+0x15c (0x637633c4) and clearer (0x63763454)
        for ch in range(10):
            self.assertEqual(run_leaf(0x637633C4, r0=ch, r1=0xD100 + ch, r2=0xD200 + ch)[1],
                             [("W", 0x114 + 8 * ch, 0xD100 + ch), ("W", 0x110 + 8 * ch, 0xD200 + ch)])
            self.assertEqual(run_leaf(0x63763454, r0=ch)[1],
                             [("W", 0x110 + 8 * ch, 0)])
        for oob in (10, 11, 0xFF, 0xFFFFFFFF):
            self.assertEqual(run_leaf(0x637633C4, r0=oob, r1=1, r2=2)[1], [])
            self.assertEqual(run_leaf(0x63763454, r0=oob)[1], [])

        self.assertGreaterEqual(len(executed), 250)

    def test_f50abc_snapshotter_0x63a77fa0_all_modes_in_unicorn(self) -> None:
        img = self.image
        stack, sent = 0x10000000, 0x10002000
        code_pages = (0x63A6F000, 0x63A70000, 0x63A71000, 0x63A77000, 0x63A78000)
        data_pages = (0x643A0000, 0x643A1000, 0x64497000, 0x644D2000, 0x645A7000, 0x645AC000)
        mmio_pages = (0xF50A0000, 0xF50B0000, 0xF50C0000)
        offsets_16 = (0x80, 0x84, 0x88, 0x8C, 0x128, 0x12C, 0x180, 0x184,
                      0x220, 0x224, 0x280, 0x284, 0x320, 0x324, 0x380, 0x384)
        snap_base = 0x643A1C78
        sel_addr = 0x64497FBC
        flg_addr = 0x64497FBB
        exec_pcs: set[int] = set()

        def run_mode(mode: int, post_flag: int) -> tuple[list[int], list[int]]:
            vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
            for p in code_pages:
                vm.mem_map(p, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
                vm.mem_write(p, img[p - BASE:p - BASE + 0x1000])
            for p in data_pages:
                vm.mem_map(p, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
                vm.mem_write(p, img[p - BASE:min(len(img), p - BASE + 0x1000)].ljust(0x1000, b"\x00"))
            for p in mmio_pages:
                vm.mem_map(p, 0x1000, u.UC_PROT_READ)
                for off in range(0, 0x1000, 4):
                    vm.mem_write(p + off, struct.pack("<I", p | off))
            vm.mem_map(stack, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
            vm.mem_map(sent, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
            vm.mem_write(sel_addr, bytes([mode]))
            vm.mem_write(flg_addr, bytes([post_flag]))
            vm.reg_write(arm.UC_ARM_REG_SP, stack + 0x800)
            vm.reg_write(arm.UC_ARM_REG_LR, sent | 1)
            mmio_reads: list[int] = []

            def on_code(_vm, pc, _sz, _u):
                if pc == sent:
                    _vm.emu_stop()
                else:
                    exec_pcs.add(pc)

            def on_mem(_vm, acc, addr, sz, _val, _u):
                if acc == u.UC_MEM_WRITE and (addr & ~0xFFF) != stack:
                    self.assertTrue(snap_base <= addr and addr + sz <= snap_base + 0x40, hex(addr))
                elif acc == u.UC_MEM_READ and (addr & ~0xFFF) in mmio_pages:
                    mmio_reads.append(addr)

            vm.hook_add(u.UC_HOOK_CODE, on_code)
            vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, on_mem)
            vm.emu_start(0x63A77FA0 | 1, sent, count=2000)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), sent)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_SP), stack + 0x800)
            snap = list(struct.unpack("<16I", bytes(vm.mem_read(snap_base, 0x40))))
            return snap, mmio_reads

        for mode in (0, *range(1, 15), 15, 0xFF):
            for flag in (0, 1):
                snap, mreads = run_mode(mode, flag)
                if mode == 1:
                    self.assertEqual(snap, [0xF50C0000 | o for o in offsets_16])
                elif mode == 2:
                    self.assertEqual(snap, [0xF50A0000 | o for o in offsets_16])
                elif mode == 3:
                    self.assertEqual(snap, [0xF50B0000 | o for o in offsets_16])
                elif mode == 4:
                    self.assertEqual(snap, [0xF50A0000 | o for o in offsets_16[:8]]
                                     + [0xF50B0000 | o for o in offsets_16[:8]])
                elif mode == 5:
                    self.assertEqual(snap, [0xF50C0000 | o for o in offsets_16[:8]]
                                     + [0xF50A0000 | o for o in offsets_16[:8]])
                elif mode == 6:
                    self.assertEqual(snap, [0xF50C0000 | o for o in offsets_16[:8]]
                                     + [0xF50B0000 | o for o in offsets_16[:8]])
                else:
                    self.assertEqual(mreads, [], f"mode {mode} should not read MMIO")

        self.assertEqual(len(exec_pcs), 565)

    def test_power_status_writer_and_formatted_checker_in_unicorn(self) -> None:
        img = self.image
        writer, checker = 0x63BDBA14, 0x63BDA988
        saved_addr = 0x64408484
        logger, formatted, consumer = 0x6393FF0C, 0x6393FF30, 0x6393F794
        locale, init = 0x643AA2C0, 0x6455E6D4
        code = (0x63BDA000, 0x63BDB000, 0x63BE0000, 0x6393F000,
                0x63AB7000, 0x63AB8000, 0x63AB9000, 0x63ABB000, 0x63ABC000,
                0x63ABD000, 0x63ABE000, 0x63ABF000, 0x63AC2000, 0x63AC4000, 0x635D9000)
        data = (0x63E39000, 0x63E3A000, 0x63ED8000, 0x63F82000, 0x63F85000,
                0x643AA000, 0x6455E000, 0x64407000, 0x64408000, 0x645A2000, 0x645A6000, 0x64333000)
        stack, inp, end = 0x13000000, 0x13002000, 0x13003000
        sp_top = stack + 0x1F00

        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        for p in code + data:
            perms = u.UC_PROT_READ | (u.UC_PROT_EXEC if p in code else 0)
            if p in (locale & ~4095, init & ~4095, saved_addr & ~4095):
                perms |= u.UC_PROT_WRITE
            vm.mem_map(p, 4096, perms)
            vm.mem_write(p, img[p - BASE:p - BASE + 4096])
        vm.mem_map(stack, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(inp, 4096, u.UC_PROT_READ)
        vm.mem_map(end, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)

        state: dict = {}

        def on_stop(_vm, pc, _sz, _u):
            if pc == logger:
                state["args"] = tuple(_vm.reg_read(r) for r in (
                    arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3))
                state["lr"] = _vm.reg_read(arm.UC_ARM_REG_LR)
            elif pc == formatted:
                state["len"] = _vm.reg_read(arm.UC_ARM_REG_R0)
                state["buf"] = _vm.reg_read(arm.UC_ARM_REG_SP)
                state["txt"] = bytes(_vm.mem_read(state["buf"], 129))
            elif pc == consumer:
                self.assertEqual(_vm.reg_read(arm.UC_ARM_REG_R0), 1)
                self.assertEqual(_vm.reg_read(arm.UC_ARM_REG_R1), state["buf"])
                self.assertEqual(_vm.reg_read(arm.UC_ARM_REG_R2), min(128, state["len"]))
                _vm.emu_stop()

        for addr in (logger, formatted, consumer):
            vm.hook_add(u.UC_HOOK_CODE, on_stop, begin=addr, end=addr)

        def run_pair(old_val: int, new_byte: int, marker: int, staged_word: int | None = None) -> str:
            vm.mem_write(locale, img[locale - BASE:locale - BASE + 54])
            vm.mem_write(init, img[init - BASE:init - BASE + 8])
            vm.mem_write(stack, b"\xa5" * 8192)
            req = bytearray(b"\x97" * 32)
            req[8] = old_val & 0xFF
            vm.mem_write(inp, bytes(req))
            vm.reg_write(arm.UC_ARM_REG_R0, inp)
            vm.reg_write(arm.UC_ARM_REG_SP, sp_top)
            vm.reg_write(arm.UC_ARM_REG_LR, end | 1)
            state.clear()
            vm.emu_start(writer | 1, end, count=96)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), end)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_R0), 1)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(saved_addr, 4)))[0], old_val & 0xFF)

            cur = old_val & 0xFF
            if staged_word is not None:
                vm.mem_write(saved_addr, struct.pack("<I", staged_word))
                cur = staged_word
            req[8] = new_byte & 0xFF
            vm.mem_write(inp, bytes(req))
            vm.reg_write(arm.UC_ARM_REG_R0, inp)
            vm.reg_write(arm.UC_ARM_REG_R1, marker)
            vm.reg_write(arm.UC_ARM_REG_SP, sp_top)
            vm.reg_write(arm.UC_ARM_REG_LR, end | 1)
            state.clear()
            vm.emu_start(checker | 1, end, count=48000)
            if marker != 1 or cur == new_byte:
                self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), end)
                self.assertEqual(vm.reg_read(arm.UC_ARM_REG_R0), 0x64407C40)
                self.assertEqual(state, {})
                return ""
            cur_s = cur - (1 << 32) if cur & 0x80000000 else cur
            want = f"FW: LiroSeq ParamCheckErr@CheckSetPowerStatus[PowerStatus] cur:{cur_s} req:{new_byte}"
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), consumer)
            self.assertEqual(state["args"], (0x63F82A6A, 0x63F8568C, cur, new_byte))
            self.assertEqual(state["lr"], end | 1)
            self.assertEqual(state["len"], len(want))
            self.assertEqual(state["txt"], want.encode("ascii").ljust(129, b"\x00"))
            return want

        trials = 0
        for val in range(256):
            for prop in (val, val ^ 0xFF, (val + 1) & 0xFF):
                run_pair(val, prop, 1)
                trials += 1
        for marker, mask in product((0, 1, 2, 255, 0x101, 0x10001, 0xFFFFFFFF), (0, 1)):
            run_pair(0x83, 0x83 ^ (0xFF if mask else 0), marker)
            trials += 1
        for word, marker in product((0x100, 0x1FF, 0x10000, 0x7FFFFFFF, 0x80000000, 0xFFFFFF00, 0xFFFFFFFF), (1, 0x101)):
            run_pair(word & 0xFF, word & 0xFF, marker, staged_word=word)
            trials += 1
        self.assertEqual(trials, 796)


if __name__ == "__main__":
    unittest.main()
