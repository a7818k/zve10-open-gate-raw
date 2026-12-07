"""Bounded Unicorn original-code contract replays for the final 10 real S2E MMIO pages (E6003).

Covers 0xF3400000 (SUGI_CLK / pbl_clkctl), 0xF3402000 (SYSV master frame clock),
0xF3440000 / 0xF3441000 / 0xF3445000 (VPH master, channel descriptors & table/sub-blocks),
0xF3442000 / 0xF3443000 (pbl_dcd units 10 & 11), and 0xF3502000 / 0xF3503000 / 0xF3506000
(DST_HV, DST_H, DST_V), plus S2E function 0x6375704c (UNMAPPED -> DECOMPILED).

Offline CI executes deterministic Thumb-2 synthetic fixtures and verifies the
committed policy-checked live hardware captures (live-mmio-msc.jsonl and
live-mmio-msc-vs-liveview.jsonl, E2291) for 0xF3402000 and 0xF3440000.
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
class OfflineS2ERemainingMmioTests(unittest.TestCase):
    """Offline CI synthetic Thumb-2 and live-oracle tests (no firmware required)."""

    def test_live_oracle_sysv_f3402_and_vph_f3440_records(self) -> None:
        msc_rows = {
            r["page"]: r
            for r in (
                json.loads(line)
                for line in (ROOT / "docs" / "avcam-map" / "live-mmio-msc.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
            )
        }
        diff_rows = {
            r["page"]: r
            for r in (
                json.loads(line)
                for line in (ROOT / "docs" / "avcam-map" / "live-mmio-msc-vs-liveview.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
            )
        }
        sysv = msc_rows["0xf3402000"]["nonzero_words"]
        self.assertEqual(sysv["0x004"], "0x00000100")
        self.assertEqual(sysv["0x01c"], "0x00000007")
        self.assertEqual(sysv["0x020"], "0x00000001")
        self.assertEqual(sysv["0x02c"], "0x0002bfe6")
        self.assertEqual(
            sorted(diff_rows["0xf3402000"]["changes"]),
            ["0x028", "0x03c", "0x094", "0x098"],
        )

        vph = msc_rows["0xf3440000"]["nonzero_words"]
        self.assertEqual(vph["0x000"], "0x00000101")
        self.assertEqual(vph["0x004"], "0x00000101")
        self.assertEqual(vph["0x028"], "0x00000111")

    def test_synthetic_sign_magnitude_21bit_sysv_codec_fixture(self) -> None:
        # Synthetic Thumb-2 encoder/decoder matching 0x63d670f8 / 0x63d67124:
        # encode(sign_neg, mag21) at +0x00:
        #   2800      cmp r0, #0
        #   bf14      ite ne
        #   f04f 5080 movne.w r0, #0x10000000
        #   2000      moveq r0, #0
        #   f3c1 0114 ubfx r1, r1, #0, #21
        #   4308      orrs r0, r1
        #   4770      bx lr
        code_base = 0x08000000
        sentinel = 0x0E000000
        fixture = bytes.fromhex("002814bf4ff080500020c1f3140108437047")
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        vm.mem_map(code_base, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(code_base, fixture)
        for neg_flag, mag, want in (
            (0, 0x0002BFE6, 0x0002BFE6),
            (1, 0x0002BFE6, 0x1002BFE6),
            (1, 0xFFFFFFFF, 0x101FFFFF),
        ):
            vm.reg_write(UC_ARM_REG_R0, neg_flag)
            vm.reg_write(UC_ARM_REG_R1, mag)
            vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
            with self.assertRaises(u.UcError):
                vm.emu_start(code_base | 1, 0, count=20)
            self.assertEqual(vm.reg_read(UC_ARM_REG_PC), sentinel)
            self.assertEqual(vm.reg_read(UC_ARM_REG_R0), want)


@unittest.skipUnless(
    HAVE_UNICORN and HAVE_CAPSTONE and _find_avcam_bin() is not None,
    "local ILCE-6400 v2.00 av-cam.bin or unicorn/capstone is not available",
)
class RealImageS2ERemainingMmioTests(unittest.TestCase):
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

    def test_f3400000_sugi_clk_and_f3402000_sysv_replay(self) -> None:
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        stack = 0x10000000
        sentinel = 0x0E000000

        for s_va, e_va in (
            (0x635DC000, 0x635DD000),
            (0x63775000, 0x63778000),
            (0x639ED000, 0x639EE000),
            (0x639F0000, 0x639F5000),
            (0x63A6C000, 0x63A6D000),
            (0x63D66000, 0x63D68000),
        ):
            self._map_from_image(vm, s_va, e_va, u.UC_PROT_READ | u.UC_PROT_EXEC)
        for rw_s, rw_e in (
            (0x6438D000, 0x6438E000),
            (0x64495000, 0x64496000),
            (0x64504000, 0x64505000),
            (0x64555000, 0x64557000),
            (0x645A2000, 0x645AF000),
        ):
            self._map_from_image(vm, rw_s, rw_e, u.UC_PROT_READ | u.UC_PROT_WRITE)

        # Map MMIO windows touched by pbl_clkctl 0x639f2de8 and SYSV
        for mmio_s, mmio_e in (
            (0xF0000000, 0xF0700000),
            (0xF1100000, 0xF1960000),
            (0xF20D0000, 0xF2A40000),
            (0xF3020000, 0xF3800000),
            (0xF7FC0000, 0xF8020000),
            (0xF8C30000, 0xF8D40000),
        ):
            vm.mem_map(mmio_s, mmio_e - mmio_s, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(stack, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)

        # Set pbl_clkctl init-once guard byte so 0x639f3fa0 takes its initialized original-code return
        vm.mem_write(0x64495A0A, b"\x01")

        # Seed CXD90045 PLL lock (+0x02C bit 1) and divider-ready (+0x004 bit 0) status bits
        # on all 5 PLL blocks configured by pbl_clkctl (0xF2A01000, 0xF2A11000/2000, 0xF2A21000/2000)
        for pll_base in (0xF2A01000, 0xF2A11000, 0xF2A12000, 0xF2A21000, 0xF2A22000):
            vm.mem_write(pll_base + 0x004, struct.pack("<I", 0x1))
            vm.mem_write(pll_base + 0x02C, struct.pack("<I", 0x2))

        # Hardware self-clearing +0x030 apply-trigger registers (polled both via helper 0x63d66b4e
        # and inline in 0x639f39d0..0x639f3e64): first read after write(1) sees 1 (exercises bne loop),
        # second read observes hardware auto-clear to 0.
        trigger_reads: dict[int, int] = {}

        def on_mmio_write(_uc: u.Uc, _acc: int, addr: int, _sz: int, val: int, _ud: object) -> None:
            if 0xF2800000 <= addr < 0xF2A40000 and val == 1:
                trigger_reads[addr] = 0

        def on_poll_code(_uc: u.Uc, pc: int, _sz: int, _ud: object) -> None:
            if pc == 0x63D66A38:
                r0_addr = vm.reg_read(UC_ARM_REG_R0)
                if r0_addr in trigger_reads:
                    trigger_reads[r0_addr] += 1
                    if trigger_reads[r0_addr] >= 2:
                        vm.mem_write(r0_addr, struct.pack("<I", 0))
                        del trigger_reads[r0_addr]

        vm.hook_add(u.UC_HOOK_MEM_WRITE, on_mmio_write)
        vm.hook_add(u.UC_HOOK_CODE, on_poll_code)

        def call(entry: int, r0: int = 0, r1: int = 0) -> int:
            vm.reg_write(UC_ARM_REG_R0, r0)
            vm.reg_write(UC_ARM_REG_R1, r1)
            vm.reg_write(UC_ARM_REG_SP, stack + 0x1800)
            vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
            with self.assertRaises(u.UcError):
                vm.emu_start(entry | 1, 0, count=25000)
            self.assertEqual(vm.reg_read(UC_ARM_REG_PC), sentinel)
            self.assertEqual(vm.reg_read(UC_ARM_REG_SP), stack + 0x1800)
            return vm.reg_read(UC_ARM_REG_R0)

        # 1) Replay all 85 TBH cases (0..0x54) + out-of-range 0x55 of pbl_clkctl 0x639f2de8
        for case_idx in range(0x56):
            call(0x639F2DE8, case_idx)
        # Also exercise the alternate chip-revision branch ([0x64555f60] == 0x50000) on PLL case 0x14
        vm.mem_write(0x64555F60, struct.pack("<I", 0x50000))
        call(0x639F2DE8, 0x14)
        # Verify case 1 wrote +0x010 = 0x1000 and +0x210 = 0x10 on 0xF3400000
        call(0x639F2DE8, 1)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF3400010, 4)))[0], 0x1000)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF3400210, 4)))[0], 0x10)

        # ORIL entry(pre) writer 0x635dc708 on 0xF3400060 / 0xF3400260
        call(0x635DC708, 0xF3400060, 0x15)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF3400060, 4)))[0], 0x15)
        # pbl_htp_set_sg / get_sg wrappers 0x63d67058(offset, val) / 0x63d67054(offset) on 0xF3400000
        call(0x63D67058, 0, 0x77)
        self.assertEqual(call(0x63D67054, 0), 0x77)

        # 2) SYSV 0xF3402000 wrappers: round-trip live hardware values (+0x01C=7, +0x020=1, +0x02C=0x0002BFE6)
        call(0x63D670AA, 0x07)
        self.assertEqual(call(0x63D670B4), 0x07)
        call(0x63D670C4, 0x01)
        self.assertEqual(call(0x63D670CE), 0x01)
        call(0x63D670DE, 0x01)
        self.assertEqual(call(0x63D670E8), 0x01)

        # +0x02C sign-magnitude 21-bit offset + bit-31 enable
        call(0x63D670F8, 0, 0x0002BFE6)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF340202C, 4)))[0], 0x0002BFE6)
        self.assertEqual(call(0x63D67124), 0x0002BFE6)
        self.assertEqual(call(0x63D67142), 0)

        call(0x63D670F8, 1, -0x0002BFE6 & 0xFFFFFFFF)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF340202C, 4)))[0], 0x9002BFE6)
        self.assertEqual(call(0x63D67124), (-0x0002BFE6) & 0xFFFFFFFF)
        self.assertEqual(call(0x63D67142), 1)

        # +0x144 RMW 0x639eddb8 (replaces bits 5:0 with 0x21)
        vm.mem_write(0xF3402144, struct.pack("<I", 0xABCDFFFF))
        call(0x639EDDB8)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF3402144, 4)))[0], 0xABCDFFE1)

        # All 10 SA-SYSV register writers 0x63a6c760..0x63a6c7cc
        for idx_s, fn_s in enumerate(range(0x63A6C760, 0x63A6C7D8, 0x0C)):
            call(fn_s, 0x1000 + idx_s)

    def test_vph_1211_leaf_bank_f3440_f3441_f3445_and_pbl_dcd_f3442_f3443(self) -> None:
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        stack = 0x10000000
        sentinel = 0x0E000000
        priv = 0x20000000

        self._map_from_image(vm, 0x639EF000, 0x639F1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        self._map_from_image(vm, 0x63A23000, 0x63A29000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        self._map_from_image(vm, 0x63A47000, 0x63A49000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        self._map_from_image(vm, 0x63D78000, 0x63D7A000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        self._map_from_image(vm, 0x63E23000, 0x63E2F000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        for rw_s, rw_e in (
            (0x6438D000, 0x6438E000),
            (0x645AC000, 0x645AE000),
        ):
            self._map_from_image(vm, rw_s, rw_e, u.UC_PROT_READ | u.UC_PROT_WRITE)

        for mmio_s, mmio_e in (
            (0xF30A0000, 0xF31E0000),
            (0xF3440000, 0xF3450000),
            (0xF3600000, 0xF3620000),
            (0xF3850000, 0xF3990000),
            (0xF3C00000, 0xF3C10000),
            (0xF8530000, 0xF8540000),
            (0xF8C30000, 0xF8D40000),
        ):
            vm.mem_map(mmio_s, mmio_e - mmio_s, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(stack, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(priv, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)

        executed: set[int] = set()
        vm.hook_add(u.UC_HOOK_CODE, lambda _uc, pc, _sz, _ud: executed.add(pc))

        def call(entry: int, r0: int = 0, r1: int = 0, r2: int = 0) -> int:
            vm.reg_write(UC_ARM_REG_R0, r0)
            vm.reg_write(UC_ARM_REG_R1, r1)
            vm.reg_write(UC_ARM_REG_R2, r2)
            vm.reg_write(UC_ARM_REG_SP, stack + 0x1800)
            vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
            with self.assertRaises(u.UcError):
                vm.emu_start(entry | 1, 0, count=4000)
            self.assertEqual(vm.reg_read(UC_ARM_REG_PC), sentinel)
            self.assertEqual(vm.reg_read(UC_ARM_REG_SP), stack + 0x1800)
            return vm.reg_read(UC_ARM_REG_R0)

        # 1) Enumerate and execute ALL 1,210 VPH leaf functions in 0x63a23678..0x63a28900
        # (0x63a28900 is the 2-byte pre-push ldr r3,[pc,...] prologue of 0x63a28902)
        cur = 0x63A23678
        leaf_starts: list[int] = []
        while cur < 0x63A28900:
            leaf_starts.append(cur)
            pc, max_t, pools = cur, cur, set()
            while pc < 0x63A28900 and pc not in pools:
                ins = list(self.md.disasm(self.data[pc - BASE:0x63A28900 - BASE], pc, count=1))[0]
                mn, op = ins.mnemonic, ins.op_str
                if mn in ("ldr", "ldr.w") and "[pc" in op:
                    la = ((ins.address + 4) & ~3) + int(op.split("#")[-1].rstrip("]"), 0)
                    if cur < la < 0x63A28900:
                        pools.add(la)
                elif mn.startswith("b") and mn not in ("bfi", "bic", "bic.w", "bkpt", "bl", "blx", "bx"):
                    t = int(op.lstrip("#").split("#")[-1], 0)
                    if cur <= t < 0x63A28900 and t > max_t:
                        max_t = t
                elif mn in ("cbz", "cbnz"):
                    t = int(op.split("#")[-1], 0)
                    if cur <= t < 0x63A28900 and t > max_t:
                        max_t = t
                pc += ins.size
                if ((mn == "bx" and op == "lr") or (mn in ("pop", "pop.w") and "pc" in op)) and pc > max_t:
                    break
            nxt = pc
            if pools:
                if (nxt & 3) == 2 and nxt < min(pools):
                    nxt += 2
                while nxt in pools or nxt <= max(pools):
                    nxt += 4
            while nxt < 0x63A28900 and struct.unpack_from("<H", self.data, nxt - BASE)[0] in (0, 0xBF00):
                nxt += 2
            cur = nxt

        self.assertEqual(len(leaf_starts), 1210)
        vm.mem_write(priv, bytes(range(256)) * 4)
        for l_va in leaf_starts:
            call(l_va, 1, 2, 3)

        # Packed-table readbacks 0x63d786c6 / 0x63d78728 (0xF3440600 / 0xF3440B00) & 33-halfword setup 0x63d79612 (0xF3445400..)
        vm.mem_write(0xF3440600, struct.pack("<H", 0x1234) * 128)
        vm.mem_write(0xF3440B00, struct.pack("<H", 0x5678) * 128)
        call(0x63D786C6, priv + 0x400)
        self.assertEqual(struct.unpack("<H", bytes(vm.mem_read(priv + 0x400, 2)))[0], 0x1234)
        call(0x63D78728, priv + 0x600)
        self.assertEqual(struct.unpack("<H", bytes(vm.mem_read(priv + 0x600, 2)))[0], 0x5678)

        vm.mem_write(priv + 0x800, struct.pack("<H", 0x0555) * 99)
        call(0x63D79612, priv + 0x800)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF3445400, 4)))[0], (0x0555 << 16) | 0x0555)

        # 2) pbl_dcd units 10 (0xF3442000) and 11 (0xF3443000): all 8 accessors 0x639efd0c..0x639efe5c
        call(0x639EFD0C)
        for dcd_base in (0xF3442000, 0xF3443000):
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(dcd_base + 0x38, 4)))[0], 1)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(dcd_base + 0x40, 4)))[0], 3)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(dcd_base + 0x44, 4)))[0], 4)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(dcd_base + 0x4C, 4)))[0], 0x02297F80)

        # Descriptor setup 0x639efd58: units 10 and 11 set +0x48 = 1; unit 2 leaves +0x48 = 0
        desc8 = struct.pack("<BBHHBB", 1, 1, 0xA000, 0xB000, 0x3C, 0x3C)
        vm.mem_write(priv + 0xA00, desc8)
        for u_id, base_u, want_48 in (
            (2, 0xF388D000, 0),
            (10, 0xF3442000, 1),
            (11, 0xF3443000, 1),
        ):
            call(0x639EFD58, u_id, priv + 0xA00)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(base_u + 0x48, 4)))[0], want_48)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(base_u + 0x28, 4)))[0], 0xA000)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(base_u + 0x30, 4)))[0], 0x3C >> 2)

            call(0x639EFDA4, u_id, 0x0F)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(base_u + 0x08, 4)))[0], 0x0F)
            call(0x639EFDE0, u_id, 0x05)
            self.assertEqual(call(0x639EFDCC, u_id), 0x05)
            for en_v in (1, 0):
                call(0x639EFE08, u_id, en_v)
                self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(base_u + 0x10, 4)))[0], en_v)
            vm.mem_write(base_u + 0x0C, struct.pack("<I", 0))
            self.assertEqual(call(0x639EFE44, u_id), 0)
            vm.mem_write(base_u + 0x0C, struct.pack("<I", 4))
            self.assertEqual(call(0x639EFE44, u_id), 1)
            call(0x639EFE5C, u_id, 0x07)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(base_u + 0x48, 4)))[0], 0x01)
            call(0x639EFE5C, u_id, 0x00)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(base_u + 0x48, 4)))[0], 0x00)

    def test_dst_hv_h_v_f3502_f3503_f3506_ctors_leaves_and_dump_0x6375704c(self) -> None:
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        stack = 0x10000000
        sentinel = 0x0E000000
        stop_pc = 0x0F000000
        priv = 0x20000000

        for s_va, e_va in (
            (0x63757000, 0x63758000),
            (0x6393F000, 0x63940000),
            (0x63A0F000, 0x63A11000),
            (0x63D6D000, 0x63D70000),
            (0x63E2E000, 0x63E2F000),
            (0x63EE9000, 0x63EEA000),
        ):
            self._map_from_image(vm, s_va, e_va, u.UC_PROT_READ | u.UC_PROT_EXEC)
        for rw_s, rw_e in (
            (0x644FF000, 0x64501000),
            (0x645A2000, 0x645AE000),
        ):
            self._map_from_image(vm, rw_s, rw_e, u.UC_PROT_READ | u.UC_PROT_WRITE)

        vm.mem_map(0xF3500000, 0x20000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(stack, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(priv, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)

        print_stops: list[tuple[int, int, int, int, int, int, int]] = []

        def on_code(_uc: u.Uc, pc: int, _sz: int, _ud: object) -> None:
            if pc == 0x6393FF0C:
                sp = vm.reg_read(UC_ARM_REG_SP)
                s0, s1, s2 = struct.unpack("<3I", bytes(vm.mem_read(sp, 12)))
                print_stops.append(
                    (
                        vm.reg_read(UC_ARM_REG_R0),
                        vm.reg_read(UC_ARM_REG_R1),
                        vm.reg_read(UC_ARM_REG_R2),
                        vm.reg_read(UC_ARM_REG_R3),
                        s0,
                        s1,
                        s2,
                    )
                )
                vm.reg_write(UC_ARM_REG_PC, stop_pc | 1)

        vm.hook_add(u.UC_HOOK_CODE, on_code)

        def call(entry: int, r0: int = 0, r1: int = 0, expect_pc: int = sentinel) -> int:
            vm.reg_write(UC_ARM_REG_R0, r0)
            vm.reg_write(UC_ARM_REG_R1, r1)
            vm.reg_write(UC_ARM_REG_SP, stack + 0x1800)
            vm.reg_write(UC_ARM_REG_LR, sentinel | 1)
            with self.assertRaises(u.UcError):
                vm.emu_start(entry | 1, 0, count=2000)
            self.assertEqual(vm.reg_read(UC_ARM_REG_PC), expect_pc)
            return vm.reg_read(UC_ARM_REG_R0)

        # 1) Construct DST_HV (0x63a10a20, 0x63e2e9b0), DST_H (0x63a0fc5c, 0x63e2ebf0), DST_V (0x63a0fe2c, 0x63e2eb1c)
        call(0x63A10A20, priv + 0x000, 0x63E2E9B0)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(priv + 0x004, 4)))[0], 0xF3500000)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(priv + 0x008, 4)))[0], 0x00002000)

        call(0x63A0FC5C, priv + 0x200, 0x63E2EBF0)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(priv + 0x288, 4)))[0], 0xF3500000)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(priv + 0x214, 4)))[0], 0x00003000)

        call(0x63A0FE2C, priv + 0x400, 0x63E2EB1C)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(priv + 0x488, 4)))[0], 0xF3500000)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(priv + 0x414, 4)))[0], 0x00006000)

        # 2) Replay inner DST posted-write/RMW leaf accessors across all 3 pages (0xF3502000, 0xF3503000, 0xF3506000)
        inner_obj = priv + 0x600
        val_ptr = priv + 0x680
        for dst_page in (0xF3502000, 0xF3503000, 0xF3506000):
            vm.mem_write(inner_obj + 8, struct.pack("<I", dst_page))
            vm.mem_write(inner_obj + 0x18, struct.pack("<I", dst_page))
            vm.mem_write(inner_obj + 0x40, struct.pack("<I", 1))
            vm.mem_write(inner_obj + 0x44, struct.pack("<I", 2))
            for fn_ptr_arg, reg_off in (
                (0x63D6E45A, 0x18),
                (0x63D6E47E, 0x1C),
                (0x63D6E4A2, 0x24),
                (0x63D6E4B2, 0x28),
                (0x63D6E4C2, 0x2C),
                (0x63D6E4D2, 0x34),
            ):
                wval = 0x33440000 | reg_off
                vm.mem_write(val_ptr, struct.pack("<I", wval))
                call(fn_ptr_arg, inner_obj, val_ptr)
                self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(dst_page + reg_off, 4)))[0], wval)
            for fn_imm_arg, reg_off in (
                (0x63D6E4F6, 0x44),
                (0x63D6E504, 0x50),
                (0x63D6E512, 0x54),
            ):
                call(fn_imm_arg, inner_obj, 0x55660000 | reg_off)
                self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(dst_page + reg_off, 4)))[0], 0x55660000 | reg_off)
            call(0x63D6E46A, inner_obj, 1)
            call(0x63D6E48E, inner_obj, 1)
            call(0x63D6E4E2, inner_obj, 3)
            call(0x63D6E520, inner_obj)
            call(0x63D6E9C8, inner_obj, val_ptr)
            call(0x63D6E9D8, inner_obj, val_ptr)
            call(0x63D6E9E8, inner_obj)
            call(0x63D6EA00, inner_obj)
            call(0x63D6EA18, inner_obj, 0x778899AA)

        # 3) Replay DST_HV block of 0x63757048 (2E span 0x6375704c) up to first 0x6393ff0c stop
        vm.mem_write(0xF3502000, struct.pack("<I", 0x11))
        vm.mem_write(0xF3502008, struct.pack("<I", 0xAB000000))
        vm.mem_write(0xF3502028, struct.pack("<I", 0x14000000))
        vm.mem_write(0xF350202C, struct.pack("<I", 0x15000000))
        vm.mem_write(0xF35020A0, struct.pack("<I", 0x0780))
        vm.mem_write(0xF35020A8, struct.pack("<I", 0x0438))
        print_stops.clear()
        call(0x63757048, expect_pc=stop_pc)
        self.assertEqual(
            print_stops,
            [(0x63EE944A, 0x11, 0xAB, 0x14000000, 0x15000000, 0x0780, 0x0438)],
        )


if __name__ == "__main__":
    unittest.main()
