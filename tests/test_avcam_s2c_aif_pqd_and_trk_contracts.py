"""Unicorn contract verification for S2C AIF0/AIF1, PQD0/PQD1 pages, and 9 S2C functions (E5001)."""
from __future__ import annotations

import hashlib
import json
import os
import struct
import unittest
from pathlib import Path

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
from tests.test_avcam_s2c_mif_and_isp_contracts import (
    ARG_PAGE,
    ARGS_REGS,
    BASE,
    CALLEE_SAVED,
    IMAGE_SHA256,
    IMAGE_SIZE,
    SENTINEL_PAGE,
    STACK_PAGE,
    _find_avcam_image,
    _walk_thumb,
)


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
    sp_delta = stop[2] if stop[0] == "return" else stop[4]
    if sp_delta == 0 and stop[-1] != saved_expected:
        raise AssertionError(f"Callee-saved registers corrupted at {entry:#x}: {stop[-1]}")
    post_mmio = {pg: bytes(vm.mem_read(pg, 0x1000)) for pg in mmio_pages}
    return stop, mmio_events, post_mmio


class TestAvcamS2cAifPqdAndTrkContracts(unittest.TestCase):
    """Offline synthetic + real-image Unicorn checks for E5001 (Slot 3 S2C)."""

    def test_constructed_aif_mode3_and_ydet_window_contract(self) -> None:
        """Offline CI self-check of AIF mode-3 0xff000000 sentinel and +0x15848..54 Ydet writes."""
        # Exact bytes of 0x63cc7f7e..0x63cc7f9c (4 Ydet window accessors):
        # add.w r0,r0,#0x15800; str r1,[r0,#0x48/#0x4c/#0x50/#0x54]; bx lr
        code = bytes.fromhex(
            "00f5ac3081647047"
            "00f5ac30c1647047"
            "00f5ac3001657047"
            "00f5ac3041657047"
        )
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        code_va, ret_va, sp_va = 0x20000000, 0x20002000, 0x20001800
        for pg in (code_va, 0x20001000, ret_va, 0xF3015000, 0xF3115000):
            vm.mem_map(pg, 0x1000, u.UC_PROT_ALL)
        vm.mem_write(code_va, code)

        for unit_base, vals in (
            (0xF3000000, (0x2C, 0x780, 0x06, 0x948)),
            (0xF3100000, (0x10, 0x500, 0x04, 0x3C0)),
        ):
            for idx, val in enumerate(vals):
                vm.reg_write(UC_ARM_REG_R0, unit_base)
                vm.reg_write(UC_ARM_REG_R1, val)
                vm.reg_write(UC_ARM_REG_SP, sp_va)
                vm.reg_write(UC_ARM_REG_LR, ret_va | 1)
                vm.emu_start((code_va + idx * 8) | 1, ret_va, count=10)
            got = struct.unpack("<4I", bytes(vm.mem_read(unit_base + 0x15848, 16)))
            self.assertEqual(got, vals)

    def test_real_avcam_aif_pqd_pages_and_9_s2c_functions(self) -> None:
        """Full Unicorn original-code verification against av-cam.bin (90d515cf...) and E2291 live dumps."""
        img_path = _find_avcam_image()
        if img_path is None:
            self.skipTest("Local av-cam.bin not present; skipping real-image Unicorn replay")

        img = img_path.read_bytes()
        self.assertEqual(len(img), IMAGE_SIZE)
        self.assertEqual(hashlib.sha256(img).hexdigest(), IMAGE_SHA256)

        # Cross-check live camera MSC & Live View dumps (docs/avcam-map/live-mmio-*.jsonl, E2291).
        msc_by_page = {
            r["page"]: r["nonzero_words"]
            for l in (PROJECT_ROOT / "docs/avcam-map/live-mmio-msc.jsonl").read_text(encoding="utf-8").splitlines()
            if l.strip()
            for r in (json.loads(l),)
        }
        lv_by_page = {
            r["page"]: r["changes"]
            for l in (PROJECT_ROOT / "docs/avcam-map/live-mmio-msc-vs-liveview.jsonl").read_text(encoding="utf-8").splitlines()
            if l.strip()
            for r in (json.loads(l),)
        }
        self.assertEqual(msc_by_page["0xf3002000"]["0x400"], "0x00000802")
        self.assertEqual(msc_by_page["0xf3002000"]["0x420"], "0xff000000")
        self.assertEqual(msc_by_page["0xf3102000"]["0x400"], "0x00010802")
        self.assertEqual(msc_by_page["0xf3102000"]["0x420"], "0xff000000")
        self.assertEqual(lv_by_page["0xf3002000"]["0x404"]["liveview"], "0x80000000")
        self.assertEqual(lv_by_page["0xf3102000"]["0x200"], {"liveview": "0x00000003", "msc": "0x00000002"})
        self.assertEqual(msc_by_page["0xf3015000"]["0x848"], "0x0000002c")
        self.assertEqual(msc_by_page["0xf3015000"]["0x84c"], "0x00000780")

        # 1. Verify AIF channel table 0x63e2374c (GOT[0x645ab0bc]) maps ch 0..5 -> 0xf3002000, ch 6..11 -> 0xf3102000.
        self.assertEqual(struct.unpack_from("<I", img, 0x645AB0BC - BASE)[0], 0x63E2374C)
        for ch in range(12):
            core_b, chan_b, meta = struct.unpack_from("<III", img, 0x63E2374C - BASE + ch * 12)
            exp_core = 0xF3002000 if ch < 6 else 0xF3102000
            exp_chan = exp_core + 0x200 + (ch % 6) * 0x80
            exp_meta = ((ch % 6) << 8) | (1 if (ch % 6) >= 3 else 0)
            self.assertEqual((core_b, chan_b, meta), (exp_core, exp_chan, exp_meta))

        executed: set[int] = set()

        # 2. Replay all 17 AIF register accessors (0x639af9dc..0x639afe4a) on AIF0 (0xf3002000), AIF1 (0xf3102000),
        #    and null-channel ch=12 (0x00000000) to achieve 100% instruction coverage and reproduce live W1 words.
        aif_accessors = [
            (0x639AF9DC, 0x639AFA96),
            (0x639AFAA4, 0x639AFACE),
            (0x639AFAD8, 0x639AFB12),
            (0x639AFB20, 0x639AFB42),
            (0x639AFB4C, 0x639AFB76),
            (0x639AFB84, 0x639AFBC2),
            (0x639AFBD0, 0x639AFC16),
            (0x639AFC24, 0x639AFC48),
            (0x639AFC54, 0x639AFC78),
            (0x639AFC84, 0x639AFCA6),
            (0x639AFCB0, 0x639AFCE0),
            (0x639AFCEC, 0x639AFD04),
            (0x639AFD0C, 0x639AFD26),
            (0x639AFD30, 0x639AFD54),
            (0x639AFD60, 0x639AFD76),
            (0x639AFD80, 0x639AFD9A),
            (0x639AFDA4, 0x639AFDBE),
            (0x639AFDC8, 0x639AFDEC),
            (0x639AFDF8, 0x639AFE1A),
            (0x639AFE24, 0x639AFE4A),
        ]
        aif_reads = [
            (0x639AF9D0, 0x639AFE58),
            (0x645AA858, 0x645AA85C),
            (0x645AB0BC, 0x645AB0C0),
            (0x63E2374C, 0x63E2386C),
        ]
        aif_writes = [(0x643681A4, 0x643681A8)]  # dummy MMIO readback flush word (*0x645aa858)

        # Reproduce exact live MSC W1 words on AIF0 ch=4 (0xf3002400 = 0x00000802, +0x20 = 0xff000000, +0x24 = 0xf60)
        # and AIF1 ch=10 (0xf3102400 = 0x00010802, +0x20 = 0xff000000, +0x24 = 0xf60) using original 0x639af9dc!
        for ch, page, b4, exp_ctrl in ((4, 0xF3002000, 0, 0x00000802), (10, 0xF3102000, 1, 0x00010802)):
            cfg_mode3 = struct.pack("<BBBBBB2xIII", 1, 0, 0, 0, b4, 3, 0x11110000, 0x00000F60, 0x22220000)
            stop, _, post = _run_thumb(
                img, 0x639AF9DC, (ch, ARG_PAGE, 0, 0),
                aif_accessors, aif_reads, aif_writes, set(),
                {ARG_PAGE: cfg_mode3, page + 0x404: struct.pack("<I", 0x80000000), page + 0x400: struct.pack("<I", 0x20)},
                (page,), executed,
            )
            self.assertEqual(stop[0], "return")
            self.assertEqual(struct.unpack_from("<I", post[page], 0x400)[0], exp_ctrl)
            self.assertEqual(struct.unpack_from("<I", post[page], 0x420)[0], 0xFF000000)
            self.assertEqual(struct.unpack_from("<I", post[page], 0x424)[0], 0x00000F60)

        # Exercise remaining branches of 0x639af9dc (read channel is_write==0, mode != 3, run>=0 vs run<0 & ~0x20)
        cfg_mode1 = struct.pack("<BBBBBB2xIII", 2, 1, 1, 1, 5, 1, 0x16118480, 0x00000A80, 0x33330000)
        _, _, post_r0 = _run_thumb(
            img, 0x639AF9DC, (6, ARG_PAGE, 0, 0),
            aif_accessors, aif_reads, aif_writes, set(), {ARG_PAGE: cfg_mode1}, (0xF3102000,), executed,
        )
        self.assertEqual(struct.unpack_from("<I", post_r0[0xF3102000], 0x220)[0], 0x16118480)
        self.assertEqual(struct.unpack_from("<I", post_r0[0xF3102000], 0x224)[0], 0x00000A80)

        for init_404 in (0, 0x80000000):
            _run_thumb(
                img, 0x639AF9DC, (4, ARG_PAGE, 0, 0),
                aif_accessors, aif_reads, aif_writes, set(),
                {ARG_PAGE: cfg_mode1, 0xF3002404: struct.pack("<I", init_404)}, (0xF3002000,), executed,
            )

        # Exercise all other 19 AIF accessors across valid channels (ch=0/5 on AIF0, ch=6/11 on AIF1) and null ch=12.
        for ch, pg in ((0, 0xF3002000), (5, 0xF3002000), (6, 0xF3102000), (11, 0xF3102000), (12, 0xF3002000)):
            # 0x639afaa4: mode 1 and mode 3
            for m_b in (1, 3):
                _run_thumb(
                    img, 0x639AFAA4, (ch, ARG_PAGE, 0, 0), aif_accessors, aif_reads, aif_writes, set(),
                    {ARG_PAGE: struct.pack("<B3xII", m_b, 0xFE2EB680, 0x148)}, (pg,), executed,
                )
            for fn_va, r1_val in (
                (0x639AFAD8, 0x0A),
                (0x639AFB20, 0),
                (0x639AFB4C, 0x0F),
                (0x639AFB84, ARG_PAGE),
                (0x639AFBD0, ARG_PAGE),
                (0x639AFC24, 0),
                (0x639AFC54, 0),
                (0x639AFC84, 0),
                (0x639AFCB0, 0),
                (0x639AFCEC, 0),
                (0x639AFD0C, 0),
                (0x639AFD30, 0),
                (0x639AFD60, 0),
                (0x639AFD80, 0),
                (0x639AFDA4, 0),
                (0x639AFDC8, 0),
                (0x639AFE24, 0x07),
            ):
                _run_thumb(
                    img, fn_va, (ch, r1_val, 0, 0), aif_accessors, aif_reads, aif_writes, set(),
                    {ARG_PAGE: bytes(range(32)), pg + 0x200: b"\xff" * 0x300}, (pg,), executed,
                )
            for bit14 in (0, 0x4000):
                chan_off = 0x200 + (ch % 6) * 0x80 if ch < 12 else 0x200
                stop, _, _ = _run_thumb(
                    img, 0x639AFDF8, (ch, 0, 0, 0), aif_accessors, aif_reads, aif_writes, set(),
                    {pg + chan_off + 0x1C: struct.pack("<I", bit14)}, (pg,), executed,
                )
                if ch < 12:
                    self.assertEqual(stop[1], 1 if bit14 else 7)

        for lo, hi in aif_accessors:
            self.assertTrue(_walk_thumb(img, BASE, lo, hi).issubset(executed), f"Incomplete AIF coverage {lo:#x}..{hi:#x}")

        # 3. Replay PQD0/PQD1 Ydet window writers (0x63cc7f76..0x63cc7f9c) and dual-instance snapshotter
        #    (0x63bb54ba..0x63bb5594) on 0xf3015000 and 0xf3115000.
        ydet_w_code = [(0x63CC7F76, 0x63CC7F9E)]
        for base_va, mmio_pg in ((0xF3000000, 0xF3015000), (0xF3100000, 0xF3115000)):
            for fn_va, off, val in (
                (0x63CC7F76, 0x840, 0x11),
                (0x63CC7F7E, 0x848, 0x2C),
                (0x63CC7F86, 0x84C, 0x780),
                (0x63CC7F8E, 0x850, 0x06),
                (0x63CC7F96, 0x854, 0x948),
            ):
                stop, _, post = _run_thumb(
                    img, fn_va, (base_va, val, 0, 0), ydet_w_code, [], [], set(), {}, (mmio_pg,), executed,
                )
                self.assertEqual(stop[0], "return")
                self.assertEqual(struct.unpack_from("<I", post[mmio_pg], off)[0], val)
        self.assertTrue(_walk_thumb(img, BASE, 0x63CC7F76, 0x63CC7F9E).issubset(executed))

        # Dual-instance reader slice 0x63bb54c4..0x63bb5594 (stopped at callback blx r4 at 0x63bb5594):
        snap_code = [(0x63BB54C4, 0x63BB5596)]
        snap_reads = [(0x63BB55C0, 0x63BB5670)]
        snap_writes = [(0x64448D3A, 0x64448DF0)]
        CB_STOP = 0x63CD1E5E
        p0_init = bytearray(0x1000)
        p1_init = bytearray(0x1000)
        u8_offs = (0x800, 0x808, 0x810, 0x814, 0x818, 0x81C, 0x824, 0x828, 0x830, 0x838, 0x83C)
        u16_offs = (0x820, 0x848, 0x84C, 0x850, 0x854)
        for idx, off in enumerate(u8_offs):
            p0_init[off] = 0x10 + idx
            p1_init[off] = 0x80 + idx
        for idx, off in enumerate(u16_offs):
            struct.pack_into("<H", p0_init, off, 0x1200 + idx)
            struct.pack_into("<H", p1_init, off, 0x3400 + idx)

        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        for pg in (0x63BB5000, 0x63CD1000, 0x64448000, STACK_PAGE, 0xF3015000, 0xF3115000):
            vm.mem_map(pg, 0x1000, u.UC_PROT_ALL)
            if BASE <= pg < BASE + len(img):
                vm.mem_write(pg, img[pg - BASE : pg - BASE + 0x1000])
        vm.mem_write(0xF3015000, bytes(p0_init))
        vm.mem_write(0xF3115000, bytes(p1_init))
        vm.reg_write(UC_ARM_REG_SP, STACK_PAGE + 0x800)
        vm.reg_write(UC_ARM_REG_R4, CB_STOP | 1)
        vm.reg_write(UC_ARM_REG_R5, 0x55AA)
        vm.reg_write(UC_ARM_REG_R6, 0x66BB)
        vm.emu_start(0x63BB54C4 | 1, 0x63BB5594, count=200)
        self.assertEqual(vm.reg_read(UC_ARM_REG_PC), 0x63BB5594)
        buf0 = bytes(vm.mem_read(0x64448DD2, 0x16))
        buf1 = bytes(vm.mem_read(0x64448D3A, 0x16))
        self.assertEqual(struct.unpack_from("<H", buf0, 6)[0], 0x1200)
        self.assertEqual(struct.unpack_from("<4H", buf0, 0x0E), (0x1201, 0x1202, 0x1203, 0x1204))
        self.assertEqual(struct.unpack_from("<H", buf1, 6)[0], 0x3400)
        self.assertEqual(struct.unpack_from("<4H", buf1, 0x0E), (0x3401, 0x3402, 0x3403, 0x3404))
        del snap_code, snap_reads, snap_writes

        # 4. Replay all 9 S2C indexed functions to 100% instruction coverage with zero synthesized callee returns!

        # (4a) 0x63614980: AdfSenserCtrl singleton getter (guard-set return + guard-clear stop at __aeabi_atexit)
        f1_code = [(0x63614968, 0x63614976), (0x63614980, 0x636149B4)]
        s1_vt = (0x63614970 + struct.unpack_from("<I", img, 0x63614978 - BASE)[0]) + struct.unpack_from("<I", img, 0x6361497C - BASE)[0]
        f1_reads = [(0x63614978, 0x63614980), (0x636149B4, 0x636149CC), (0x645A69EC, 0x645A69F0), (0x645A8C08, 0x645A8C0C), (s1_vt, s1_vt + 4), (0x641905DC, 0x641905E4)]
        f1_writes = [(0x641905DC, 0x641905E4)]
        stop, _, _ = _run_thumb(img, 0x63614980, (0, 0, 0, 0), f1_code, f1_reads, f1_writes, {0x63AB27C4}, {0x641905DC: struct.pack("<I", 1)}, (), executed)
        self.assertEqual(stop[:3], ("return", 0x641905E0, 0))
        stop, _, _ = _run_thumb(img, 0x63614980, (0, 0, 0, 0), f1_code, f1_reads, f1_writes, {0x63AB27C4}, {0x641905DC: struct.pack("<I", 0)}, (), executed)
        self.assertEqual(stop[:2], ("stop", 0x63AB27C4))
        self.assertEqual(stop[2][0], 0x641905E0)
        self.assertTrue(_walk_thumb(img, BASE, 0x63614968, 0x63614976).issubset(executed))
        self.assertTrue(_walk_thumb(img, BASE, 0x63614980, 0x636149B4).issubset(executed))

        # (4b) 0x63641e44: Imola channel reset (0x639d3d68 + suppressed 0x63d5ad58 + leaf getters + tail 0x63c235da)
        f2_code = [
            (0x63641E44, 0x63641EC4),
            (0x639D3D68, 0x639D3DB4),
            (0x63D5AD58, 0x63D5AD80),
            (0x639D3E04, 0x639D3E26),
            (0x639D3F24, 0x639D3F2C),
            (0x63C15E4A, 0x63C15E4E),
            (0x63C16F52, 0x63C16F58),
            (0x63C19D30, 0x63C19D3C),
            (0x63C17086, 0x63C1708A),
        ]
        got_slot_f2 = (0x63641E58 + struct.unpack_from("<I", img, 0x63641EC4 - BASE)[0]) + struct.unpack_from("<I", img, 0x63641ED0 - BASE)[0]
        got_ptr_f2 = struct.unpack_from("<I", img, got_slot_f2 - BASE)[0]
        f2_reads = [
            (0x63641EC4, 0x63641ED4),
            (0x639D3DB4, 0x639D3DD0),
            (0x639D3F2C, 0x639D3F60),
            (0x64386FA4, 0x64386FB0),
            (got_slot_f2, got_slot_f2 + 4),
            (got_ptr_f2, got_ptr_f2 + 4),
        ]
        obj_a, obj_b, inner_v, leaf_v = ARG_PAGE, ARG_PAGE + 0x400, ARG_PAGE + 0x800, ARG_PAGE + 0x900
        priv_f2 = {
            0x64386FAC: struct.pack("<I", 1),
            0x64386FA4: b"\x01",
            obj_a: struct.pack("<I", inner_v),
            obj_a + 0x2BC: struct.pack("<I", 0xABCD1234),
            inner_v: struct.pack("<II", leaf_v, 0x85),
            leaf_v + 0x24: struct.pack("<I", 0x778899AA),
            obj_b + 0x14: b"\x03",
            obj_b + 0x24 + 0x36: b"\x2A",
        }
        stop, _, _ = _run_thumb(img, 0x63641E44, (obj_a, obj_b, 0, 0), f2_code, f2_reads, [], {0x63C235DA}, priv_f2, (), executed, limit=3000)
        self.assertEqual(stop[:5], ("stop", 0x63C235DA, (obj_a + 4, 0, 0x2A, inner_v), SENTINEL_PAGE | 1, 0))
        self.assertTrue(_walk_thumb(img, BASE, 0x63641E44, 0x63641EC4).issubset(executed))

        # (4c) 0x6375a9a6 (+ unsplit 0x6375a9d0)
        f3_code = [(0x6375A9A6, 0x6375A9C6), (0x6375A9D0, 0x6375A9D6), (0x63758E24, 0x63758E32), (0x6375A8A8, 0x6375A8B6)]
        s3_a = (0x63758E2C + struct.unpack_from("<I", img, 0x63758E34 - BASE)[0]) + struct.unpack_from("<I", img, 0x63758E38 - BASE)[0]
        s3_b = (0x6375A8B0 + struct.unpack_from("<I", img, 0x6375A8B8 - BASE)[0]) + struct.unpack_from("<I", img, 0x6375A8BC - BASE)[0]
        f3_reads = [(0x63758E34, 0x63758E3C), (0x6375A8B8, 0x6375A8C0), (0x6375A9D8, 0x6375A9DC), (s3_a, s3_a + 4), (s3_b, s3_b + 4)]
        stop, _, _ = _run_thumb(
            img, 0x6375A9A6, (ARG_PAGE, 0, 4, ARG_PAGE + 0x100),
            f3_code, f3_reads, [], set(), {ARG_PAGE + 0x104: struct.pack("<I", 0x50000000)}, (), executed,
        )
        self.assertEqual(stop[:3], ("return", ARG_PAGE, 0))
        stop, ev, _ = _run_thumb(img, 0x6375A9D0, (0x10001, 0, 0, 0), f3_code, f3_reads, [], set(), {}, (0xF3120000,), executed)
        self.assertEqual(stop[0], "return")
        self.assertEqual(ev, [(0x6375A9D2, "write", 0xF3120048, 4, 0x10001)])
        self.assertTrue(_walk_thumb(img, BASE, 0x6375A9A6, 0x6375A9C6).issubset(executed))
        self.assertTrue(_walk_thumb(img, BASE, 0x6375A9D0, 0x6375A9D6).issubset(executed))

        # (4d) 0x6375bbbc: reads [0xf3402028] & 1, writes inverted bit to bit 16 of 0xf3120038, 0xf3000038, 0xf3100038
        f4_code = [(0x6375BBBC, 0x6375BBE6), (0x63D67532, 0x63D67542), (0x63D66A38, 0x63D66A44), (0x63CC3B64, 0x63CC3B6E), (0x63CC3B92, 0x63CC3B9C)]
        f4_reads = [(0x6375BBE8, 0x6375BBF0)]
        for src_bit, exp_bit in ((0, 1), (1, 0)):
            stop, _, post = _run_thumb(
                img, 0x6375BBBC, (0, 0, 0, 0), f4_code, f4_reads, [], set(),
                {0xF3402028: struct.pack("<I", src_bit), 0xF3120038: struct.pack("<I", 0xAA000055), 0xF3000038: struct.pack("<I", 0xBB010066), 0xF3100038: struct.pack("<I", 0xCC010077)},
                (0xF3402000, 0xF3120000, 0xF3000000, 0xF3100000), executed,
            )
            self.assertEqual(stop[0], "return")
            self.assertEqual((struct.unpack_from("<I", post[0xF3120000], 0x38)[0] >> 16) & 1, exp_bit)
            self.assertEqual((struct.unpack_from("<I", post[0xF3000000], 0x38)[0] >> 16) & 1, exp_bit)
            self.assertEqual((struct.unpack_from("<I", post[0xF3100000], 0x38)[0] >> 16) & 1, exp_bit)
        self.assertTrue(_walk_thumb(img, BASE, 0x6375BBBC, 0x6375BBE6).issubset(executed))

        # (4e) 0x6376a0b0 (+ 6 unsplit [TRK] state accessors 0x6376a0d0..0x6376a112) & (4f) 0x637749d0 ([STAPLE] comp_cbfunc)
        # Run [TRK] logger 0x63763eb4 as 100% original code through snprintf (0x63abea24) with ring-full [0x641dd018]=0x200!
        formatter_pages = [
            (0x63AB7000, 0x63ABA000),
            (0x63ABB000, 0x63AC0000),
            (0x63AC2000, 0x63AC3000),
            (0x63AC4000, 0x63AC5000),
            (0x635D9000, 0x635DA000),
        ]
        trk_code = [
            (0x6376A0B0, 0x6376A0CA),
            (0x6376A0D0, 0x6376A0D8),
            (0x6376A0DC, 0x6376A0E4),
            (0x6376A0E8, 0x6376A0F0),
            (0x6376A0F4, 0x6376A0FC),
            (0x6376A100, 0x6376A108),
            (0x6376A10C, 0x6376A114),
            (0x637748BC, 0x637748C4),
            (0x637748C8, 0x637748D0),
            (0x637749D0, 0x63774A0A),
            (0x63CD1E5E, 0x63CD1E60),
            (0x63763EB4, 0x63763F2C),
        ] + formatter_pages
        trk_globals = [
            0x6376A0D6 + struct.unpack_from("<I", img, 0x6376A0D8 - BASE)[0],
            0x6376A0EE + struct.unpack_from("<I", img, 0x6376A0F0 - BASE)[0],
            0x6376A106 + struct.unpack_from("<I", img, 0x6376A108 - BASE)[0],
            0x637748C2 + struct.unpack_from("<I", img, 0x637748C4 - BASE)[0],
        ]
        trk_reads = [
            (0x6376A0CC, 0x6376A118),
            (0x637748C4, 0x637748D4),
            (0x63774A0C, 0x63774A10),
            (0x63763F2C, 0x63763F3C),
            (0x63E39000, 0x63E3B000),
            (0x63ED8000, 0x63ED9000),
            (0x63EE0000, 0x63EF2000),
            (0x645A6000, 0x645AB000),
            (0x6445E1B0, 0x6445E1B4),
            (0x641DD018, 0x641DD024),
            (0x643AA000, 0x643AB000),
            (0x6455E000, 0x6455F000),
        ] + [(g & ~3, (g & ~3) + 8) for g in trk_globals]
        trk_writes = [(0x643AA2C0, 0x643AA300), (0x6455E6D0, 0x6455E6E0)] + [(g & ~3, (g & ~3) + 8) for g in trk_globals]

        # 0x6376a0b0: null callback -> runs original [TRK] logger 0x63763eb4 through bx lr; non-null -> calls 0x63cd1e5e
        stop, _, _ = _run_thumb(
            img, 0x6376A0B0, (0, 0x1234, 0, 0), trk_code, trk_reads, trk_writes, set(),
            {0x641DD018: struct.pack("<I", 0x200)}, (), executed, limit=15000,
        )
        self.assertEqual(stop[0], "return")
        stop, _, _ = _run_thumb(
            img, 0x6376A0B0, (0x63CD1E5E | 1, 0x7788, 0, 0), trk_code, trk_reads, trk_writes, set(), {}, (), executed,
        )
        self.assertEqual(stop[:3], ("return", 0x7788, 0))
        for (setter_va, getter_va, val, width), glob_va in zip(
            (
                (0x6376A0D0, 0x6376A0DC, 0xCAFEBABE, 4),
                (0x6376A0E8, 0x6376A0F4, 0x5A, 1),
                (0x6376A100, 0x6376A10C, 0xA5, 1),
            ),
            trk_globals[:3],
        ):
            stop_s, _, _ = _run_thumb(img, setter_va, (val, 0, 0, 0), trk_code, trk_reads, trk_writes, set(), {}, (), executed)
            self.assertEqual(stop_s[0], "return")
            raw_v = struct.pack("<I", val) if width == 4 else bytes([val])
            stop_g, _, _ = _run_thumb(img, getter_va, (0, 0, 0, 0), trk_code, trk_reads, trk_writes, set(), {glob_va: raw_v}, (), executed)
            self.assertEqual(stop_g[:2], ("return", val))

        # 0x637749d0 ([STAPLE] comp_cbfunc): handle==0 -> original 0x63763eb4 return; handle!=0 -> copies 3 fields & tail 0x63763f6c
        staple_h_va = trk_globals[3]
        stop, _, _ = _run_thumb(
            img, 0x637749D0, (ARG_PAGE, 0, 0, 0), trk_code, trk_reads, trk_writes, {0x63763F6C},
            {staple_h_va: struct.pack("<I", 0), 0x641DD018: struct.pack("<I", 0x200)}, (), executed, limit=15000,
        )
        self.assertEqual(stop[0], "return")
        msg_buf = ARG_PAGE + 0x200
        in_rec = bytearray(16)
        in_rec[6], in_rec[7], in_rec[10] = 0x12, 0x34, 0x56
        stop, _, _ = _run_thumb(
            img, 0x637749D0, (ARG_PAGE, 0, 0, 0), trk_code, trk_reads, trk_writes, {0x63763F6C},
            {staple_h_va: struct.pack("<I", msg_buf), ARG_PAGE: bytes(in_rec)}, (), executed,
        )
        self.assertEqual(stop[:2], ("stop", 0x63763F6C))
        self.assertEqual(stop[2][0], msg_buf)
        self.assertEqual(stop[3], SENTINEL_PAGE | 1)
        self.assertTrue(_walk_thumb(img, BASE, 0x6376A0B0, 0x6376A0CA).issubset(executed))
        self.assertTrue(_walk_thumb(img, BASE, 0x637749D0, 0x63774A0A).issubset(executed))

        # (4g) 0x6395aad8: CamPig0/CamPig1 +0xc4 selector calling 0x6395aab8 and tail-calling 0x639c0010
        f7_code = [(0x6395AAB8, 0x6395AACE), (0x6395AAD8, 0x6395AB0E)]
        guard_95 = 0x6395AAC0 + struct.unpack_from("<I", img, 0x6395AAD0 - BASE)[0]
        ptr_95 = 0x6395AACC + struct.unpack_from("<I", img, 0x6395AAD4 - BASE)[0]
        got_95 = (0x6395AAE0 + struct.unpack_from("<I", img, 0x6395AB14 - BASE)[0]) + struct.unpack_from("<I", img, 0x6395AB18 - BASE)[0]
        got_95_obj = struct.unpack_from("<I", img, got_95 - BASE)[0]
        f7_reads = [(0x6395AAD0, 0x6395AAD8), (0x6395AB10, 0x6395AB1C), (guard_95, guard_95 + 4), (ptr_95, ptr_95 + 4), (got_95, got_95 + 4), (got_95_obj, got_95_obj + 8)]
        stop, _, _ = _run_thumb(
            img, 0x6395AAD8, (0, 0, 0, 0), f7_code, f7_reads, [], {0x639C0010},
            {guard_95: b"\x01", ptr_95: struct.pack("<I", 0)}, (), executed,
        )
        self.assertEqual(stop[:3], ("return", 0, 0))
        for flag_b, exp_mmio in ((0, 0xF3000000), (1, 0xF3100000)):
            stop, _, _ = _run_thumb(
                img, 0x6395AAD8, (0, 0, 0, 0), f7_code, f7_reads, [], {0x639C0010},
                {guard_95: b"\x01", ptr_95: struct.pack("<I", 0x64001000), got_95_obj + 3: bytes([flag_b])}, (), executed,
            )
            self.assertEqual(stop[:5], ("stop", 0x639C0010, (0x640010C4, exp_mmio, 0x20000, flag_b), SENTINEL_PAGE | 1, 0))
        self.assertTrue(_walk_thumb(img, BASE, 0x6395AAD8, 0x6395AB0E).issubset(executed))

        # (4h) 0x63afa112 (true entry 0x63afa110, + unsplit 0x63afa194 & 0x63afa1b2)
        f8_code = [(0x63AFA110, 0x63AFA18E), (0x63AFA194, 0x63AFA1AA), (0x63AFA1B0, 0x63AFA1DE), (0x638A5AFC, 0x638A5B04), (0x6386C6EC, 0x6386C702)]
        b_8a = 0x638A5B02 + struct.unpack_from("<I", img, 0x638A5B04 - BASE)[0]
        got_86 = (0x6386C6F4 + struct.unpack_from("<I", img, 0x6386C704 - BASE)[0]) + struct.unpack_from("<I", img, 0x6386C708 - BASE)[0]
        obj_86 = struct.unpack_from("<I", img, got_86 - BASE)[0]
        bss_b2 = 0x63AFA1BE + struct.unpack_from("<I", img, 0x63AFA1E0 - BASE)[0]
        f8_reads = [
            (0x63AFA190, 0x63AFA194), (0x63AFA1AC, 0x63AFA1B0), (0x63AFA1E0, 0x63AFA1E4),
            (0x638A5B04, 0x638A5B08), (0x6386C704, 0x6386C70C), (0x63E699C0, 0x63E699E0),
            (b_8a, b_8a + 4), (got_86, got_86 + 4), (obj_86 + 0x4C, obj_86 + 0x50),
        ]
        f8_writes = [(bss_b2, bss_b2 + 0x48)]
        # Exercise all branches of 0x63afa110: key=0x0b10 (val=2) with +0x484 in {0, 8, 5, 3},
        # key=0x9999 (miss -> r5=1) & key=0x0b00 (val=1) across 0x638a5afc / 0x6386c6ec / +0x13c / +0x90
        inner_f8 = ARG_PAGE + 0x200
        for w484, exp_r0 in ((0, 3), (8, 3), (5, 3), (3, 2)):
            stop, _, _ = _run_thumb(
                img, 0x63AFA110, (ARG_PAGE, ARG_PAGE + 0x100, 0, 0), f8_code, f8_reads, f8_writes, {0x6386C70C},
                {ARG_PAGE: struct.pack("<I", inner_f8), inner_f8 + 0x12: struct.pack("<H", 0x0B10), inner_f8 + 0x484: struct.pack("<I", w484)},
                (), executed,
            )
            self.assertEqual(stop[:2], ("stop", 0x6386C70C))
            self.assertEqual(stop[2][0], exp_r0)
        for key_h, flag_8a, flag_86, w13c, w90, exp_r0 in (
            (0x9999, 0, 1, 0, 0, 1),
            (0x0B11, 1, 0, 0, 0, 1),
            (0x0B11, 1, 1, 0x24, 0, 1),
            (0x0B11, 1, 1, 0x10, 0x10, 1),
            (0x0B11, 1, 1, 0x10, 0x20, 4),
        ):
            stop, _, _ = _run_thumb(
                img, 0x63AFA110, (ARG_PAGE, ARG_PAGE + 0x100, 0, 0), f8_code, f8_reads, f8_writes, {0x6386C70C},
                {
                    ARG_PAGE: struct.pack("<I", inner_f8),
                    inner_f8 + 0x12: struct.pack("<H", key_h),
                    inner_f8 + 0x90: struct.pack("<I", w90),
                    inner_f8 + 0x13C: struct.pack("<I", w13c),
                    b_8a: bytes([flag_8a]),
                    obj_86 + 0x4C: bytes([flag_86]),
                },
                (), executed,
            )
            self.assertEqual(stop[:2], ("stop", 0x6386C70C))
            self.assertEqual(stop[2][0], exp_r0)
        # Exercise 0x63afa194(1) and 0x63afa1b0 (push {r3, lr}; movs r0,#0; bl 0x63afa194; zero 64B)
        _, _, post = _run_thumb(img, 0x63AFA194, (1, 0, 0, 0), f8_code, f8_reads, f8_writes, set(), {0xF3015E00: struct.pack("<I", 0)}, (0xF3015000,), executed)
        self.assertEqual(struct.unpack_from("<I", post[0xF3015000], 0xE00)[0], 0x10000)
        stop, _, post = _run_thumb(
            img, 0x63AFA1B0, (0, 0, 0, 0), f8_code, f8_reads, f8_writes, set(),
            {0xF3015E00: struct.pack("<I", 0x10000), bss_b2: b"\xff" * 0x44}, (0xF3015000,), executed,
        )
        self.assertEqual(stop[0], "return")
        self.assertEqual(struct.unpack_from("<I", post[0xF3015000], 0xE00)[0], 0)
        self.assertTrue(_walk_thumb(img, BASE, 0x63AFA110, 0x63AFA18E).issubset(executed))
        self.assertTrue(_walk_thumb(img, BASE, 0x63AFA194, 0x63AFA1AA).issubset(executed))
        self.assertTrue(_walk_thumb(img, BASE, 0x63AFA1B0, 0x63AFA1DE).issubset(executed))

        # (4i) 0x63afa4dc: dual-slot BCD nibble unpacker & blank-fill programmer -> 0xf3015e00..0xf3015e3b
        f9_code = [
            (0x63AFA4DC, 0x63AFA5A6),
            (0x6393E1E8, 0x6393E23E),
            (0x63AFA39C, 0x63AFA3D0),
            (0x63AFA3D8, 0x63AFA3F8),
            (0x63AFA404, 0x63AFA440),
        ]
        got_93 = 0x6393E1F2 + struct.unpack_from("<I", img, 0x6393E240 - BASE)[0]
        s93_a = struct.unpack_from("<I", img, got_93 + struct.unpack_from("<I", img, 0x6393E244 - BASE)[0] - BASE)[0]
        s93_b = struct.unpack_from("<I", img, got_93 + struct.unpack_from("<I", img, 0x6393E248 - BASE)[0] - BASE)[0]
        s93_c = struct.unpack_from("<I", img, got_93 + struct.unpack_from("<I", img, 0x6393E24C - BASE)[0] - BASE)[0]
        got_af = 0x63AFA4F0 + struct.unpack_from("<I", img, 0x63AFA5BC - BASE)[0]
        obj_af = struct.unpack_from("<I", img, got_af + struct.unpack_from("<I", img, 0x63AFA5C0 - BASE)[0] - BASE)[0]
        src_bcd = 0x63AFA4EE + struct.unpack_from("<I", img, 0x63AFA5B8 - BASE)[0]
        dst_93 = 0x63AFA50C + struct.unpack_from("<I", img, 0x63AFA5C4 - BASE)[0]
        f9_reads = [
            (0x63AFA5A8, 0x63AFA5DC),
            (0x6393E240, 0x6393E250),
            (0x63AFA3D0, 0x63AFA3D8),
            (0x63AFA3F8, 0x63AFA404),
            (0x63AFA440, 0x63AFA454),
            (0x645A2000, 0x645AC000),
            (0x64439EA4, 0x64439EA8),
            (0x64499800, 0x64499900),
            (s93_a, s93_a + 0x48),
            (s93_b, s93_b + 8),
            (s93_c, s93_c + 0x20),
            (obj_af + 0xC0, obj_af + 0xC4),
            (src_bcd, src_bcd + 0x20),
        ]
        f9_writes = [(0x64499800, 0x64499900), (dst_93, dst_93 + 0x50)]
        for c0, c1, mode_93 in ((0, 0, 0), (1, 1, 0), (1, 0, 1)):
            stop, _, _ = _run_thumb(
                img, 0x63AFA4DC, (0, 0, 0, 0), f9_code, f9_reads, f9_writes, set(),
                {
                    obj_af + 0xC0: bytes([c0, c1]),
                    s93_b: bytes([mode_93]),
                    src_bcd: bytes(range(0x10, 0x20)),
                },
                (0xF3015000,), executed, limit=8000,
            )
            self.assertEqual(stop[0], "return")
        self.assertTrue(_walk_thumb(img, BASE, 0x63AFA4DC, 0x63AFA5A6).issubset(executed))
        self.assertTrue(_walk_thumb(img, BASE, 0x6393E1E8, 0x6393E23E).issubset(executed))


if __name__ == "__main__":
    unittest.main()
