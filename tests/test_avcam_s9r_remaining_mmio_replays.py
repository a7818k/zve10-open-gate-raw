"""Unicorn original-code replays for the 9 remaining genuine Shard 9R MMIO pages:
- SPEC_READY (zero synthesized returns across entire av-cam.bin accessor surface):
  0xf3200000, 0xf3a50000, 0xf3a51000, 0xf3e00000, 0xf4005000, 0xf4006000, 0xf500e000
- DECOMPILED (all pure-leaf accessors replayed in Unicorn; polling callers invoke
  liro.ko dly_tsk service thunk 0x635dd420):
  0xf4001000, 0xf4004000
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import struct
import unittest

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

try:
    import unicorn as u
    from unicorn import arm_const as arm
    HAVE_UNICORN = True
except ImportError:  # pragma: no cover
    HAVE_UNICORN = False

ROOT = Path(__file__).resolve().parents[1]
BASE = 0x635C6000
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
            if hashlib.sha256(path.read_bytes()).hexdigest() == EXPECTED_SHA:
                return path
    return None


AVCAM_PATH = _find_avcam_bin()


class ShardMetadataE7004Tests(unittest.TestCase):
    def test_s9r_remaining_mmio_pages_states_and_citations(self) -> None:
        s9r = json.loads((ROOT / "docs/avcam-map/shards/S9R_residue.json").read_text(encoding="utf-8"))
        by_page = {m["page"]: m for m in s9r["items"]["mmio"]}
        for page in ("0xf3200000", "0xf3a50000", "0xf3a51000", "0xf3e00000",
                     "0xf4005000", "0xf4006000", "0xf500e000"):
            self.assertEqual(by_page[page]["state"], "SPEC_READY", page)
            self.assertIn("E7004", by_page[page]["notes"], page)
        for page in ("0xf4001000", "0xf4004000"):
            self.assertIn(by_page[page]["state"], ("DECOMPILED", "SPEC_READY"), page)
            self.assertIn("E7004", by_page[page]["notes"], page)


@unittest.skipUnless(HAVE_UNICORN and AVCAM_PATH is not None,
                     "requires unicorn and local ILCE-6400 v2.00 av-cam.bin")
class S9RRemainingMmioReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        assert AVCAM_PATH is not None
        cls.image = AVCAM_PATH.read_bytes()
        cls.md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def test_f3e00000_all_54_pure_leaf_accessors(self) -> None:
        img = self.image
        pools = {}
        for pos in range(0x6378A4AC - BASE, 0x6378A980 - BASE, 4):
            w = struct.unpack_from("<I", img, pos)[0]
            if (w & 0xFFFFF000) == 0xF3E00000:
                pools[BASE + pos] = w
        self.assertEqual(len(pools), 54)

        entries = []
        for pva in sorted(pools):
            sites = [
                BASE + pos
                for pos in range(max(0x6378A4AC - BASE, pva - 0x400 - BASE), pva - BASE, 2)
                if (struct.unpack_from("<H", img, pos)[0] & 0xF800) == 0x4800
                and (((BASE + pos + 4) & ~3) + (struct.unpack_from("<H", img, pos)[0] & 0xFF) * 4) == pva
            ]
            self.assertTrue(sites)
            entries.append(sites[0])

        stack, sent = 0x10000000, 0x10002000
        for entry in entries:
            vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
            vm.mem_map(0x6378A000, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
            vm.mem_write(0x6378A000, img[0x6378A000 - BASE:0x6378B000 - BASE])
            vm.mem_map(0xF3E00000, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
            vm.mem_write(0xF3E00000, b"\x55\xaa\x33\xcc" * 1024)
            vm.mem_map(stack, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
            vm.mem_map(sent, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
            vm.reg_write(arm.UC_ARM_REG_R0, 0x1234567F)
            vm.reg_write(arm.UC_ARM_REG_R1, 0x89ABCDEF)
            vm.reg_write(arm.UC_ARM_REG_SP, stack + 0x800)
            vm.reg_write(arm.UC_ARM_REG_LR, sent | 1)
            events = []
            vm.hook_add(
                u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE,
                lambda _v, acc, addr, sz, _val, _u: events.append((acc, addr - 0xF3E00000, sz))
                if 0xF3E00000 <= addr < 0xF3E01000 else None,
            )
            vm.emu_start(entry | 1, sent, count=32)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), sent)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_SP), stack + 0x800)
            self.assertGreaterEqual(len(events), 1)

    def test_f3a50000_and_f3a51000_all_218_apl_selector2_subfunctions(self) -> None:
        img = self.image
        md = self.md
        apl_entries = []
        pos, end_apl = 0x6374F904, 0x63751FE8
        while pos < end_apl:
            while pos < end_apl:
                if (pos & 3) == 0:
                    w = struct.unpack_from("<I", img, pos - BASE)[0]
                    if (w & 0xFFF00000) in (0xF3800000, 0xF3900000, 0xF3A00000) or (0x63DF0000 <= w < 0x63E10000) or (0x00500000 < w < 0x01000000):
                        pos += 4
                        continue
                if struct.unpack_from("<H", img, pos - BASE)[0] in (0x0000, 0xBF00):
                    pos += 2
                    continue
                break
            if pos >= end_apl:
                break
            f_start = pos
            apl_entries.append(f_start)
            max_t, cur, pools_here = f_start, f_start, set()
            while cur < end_apl:
                if cur in pools_here:
                    cur += 4
                    continue
                ins = next(md.disasm(img[cur - BASE:cur - BASE + 4], cur))
                mn, op = ins.mnemonic, ins.op_str
                if mn in ("ldr", "ldr.w") and "[pc" in op:
                    imm = int(op.split("#")[1].rstrip("]"), 0)
                    pva = (((cur + 4) & ~3) + imm) if "#-" not in op else (((cur + 4) & ~3) - imm)
                    pools_here.add(pva)
                if mn.startswith("b") and mn not in ("bfi", "bfc", "bic", "bic.w", "bics", "bkpt", "bx", "bl", "blx"):
                    m = re.search(r"#(0x[0-9a-fA-F]+)", op)
                    if m and f_start <= int(m.group(1), 16) < f_start + 0x200:
                        max_t = max(max_t, int(m.group(1), 16))
                is_ret = (mn == "bx" and op == "lr") or (mn in ("pop", "pop.w") and "pc" in op) or (mn == "b.w" and "0x63cb" in op)
                cur += ins.size
                if is_ret and cur > max_t:
                    if pools_here:
                        cur = max(cur, max(pools_here) + 4)
                    break
            pos = cur

        self.assertEqual(len(apl_entries), 218)
        scratch, stack, sent = 0x10000000, 0x10003000, 0x10004000
        buf = scratch + 0x100
        f3a50_hits, f3a51_hits = 0, 0

        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        for s, e in ((0x6374F000, 0x63753000), (0x63AB8000, 0x63AB9000), (0x63CB9000, 0x63CBA000)):
            vm.mem_map(s, e - s, u.UC_PROT_READ | u.UC_PROT_EXEC)
            vm.mem_write(s, img[s - BASE:e - BASE])
        for dp in (0x63DFB000, 0x6445D000, 0x6445E000):
            vm.mem_map(dp, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
            vm.mem_write(dp, img[dp - BASE:dp - BASE + 0x1000])
        vm.mem_map(scratch, 0x4000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(sent, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        for mp in (0xF3850000, 0xF3851000, 0xF3950000, 0xF3951000, 0xF3A50000, 0xF3A51000):
            vm.mem_map(mp, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)

        touched: set[int] = set()
        vm.hook_add(
            u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE,
            lambda _v, _acc, addr, _sz, _val, _u: touched.add(addr & ~0xFFF)
            if 0xF3A50000 <= addr < 0xF3A52000 else None,
        )

        blob = bytes(i % 251 for i in range(0x1000))
        for fva in apl_entries:
            touched.clear()
            vm.mem_write(buf, blob)
            vm.mem_write(0xF3A50000, b"\x11\x22\x33\x44" * 1024)
            vm.mem_write(0xF3A51000, b"\x11\x22\x33\x44" * 1024)
            head = list(md.disasm(img[fva - BASE:fva - BASE + 16], fva))[:3]
            sel_r0 = any(i.mnemonic in ("cmp", "cmp.w") and i.op_str.startswith("r0, #") for i in head)
            vm.reg_write(arm.UC_ARM_REG_R0, 2 if sel_r0 else buf)
            vm.reg_write(arm.UC_ARM_REG_R1, buf if sel_r0 else 2)
            vm.reg_write(arm.UC_ARM_REG_R2, buf)
            vm.reg_write(arm.UC_ARM_REG_SP, stack + 0x800)
            vm.reg_write(arm.UC_ARM_REG_LR, sent | 1)
            vm.emu_start(fva | 1, sent, count=25000)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), sent)
            if 0xF3A50000 in touched:
                f3a50_hits += 1
            if 0xF3A51000 in touched:
                f3a51_hits += 1

        self.assertEqual((f3a50_hits, f3a51_hits), (198, 20))

    def test_f500e000_leaf_and_gated_caller_in_unicorn(self) -> None:
        img = self.image
        stack, sent = 0x10003000, 0x10004000
        g1, g2, done_va = 0x644968B0, 0x6449651D, 0x64495B16

        for gate1, gate2, already_done in ((0, 0, 0), (1, 0, 0), (1, 1, 0), (1, 1, 1)):
            vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
            for cp in (0x63A2D000, 0x63A42000):
                vm.mem_map(cp, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
                vm.mem_write(cp, img[cp - BASE:cp - BASE + 0x1000])
            for dp in (0x64495000, 0x64496000):
                vm.mem_map(dp, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
                vm.mem_write(dp, img[dp - BASE:dp - BASE + 0x1000])
            for mp in (0xF3000000, 0xF3010000, 0xF3015000, 0xF500E000):
                vm.mem_map(mp, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
            vm.mem_map(stack, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
            vm.mem_map(sent, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
            vm.mem_write(g1, bytes([gate1]))
            vm.mem_write(g2, bytes([gate2]))
            vm.mem_write(done_va, bytes([already_done]))
            vm.reg_write(arm.UC_ARM_REG_SP, stack + 0x800)
            vm.reg_write(arm.UC_ARM_REG_LR, sent | 1)
            writes: list[tuple[int, int]] = []
            vm.hook_add(
                u.UC_HOOK_MEM_WRITE,
                lambda _v, _acc, addr, _sz, val, _u: writes.append((addr, val & 0xFFFFFFFF))
                if addr >= 0xF0000000 else None,
            )
            vm.emu_start(0x63A2DD60 | 1, sent, count=100)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), sent)
            if gate1 == 1 and gate2 == 1 and already_done == 0:
                self.assertEqual(writes, [
                    (0xF3015000, 1),
                    (0xF3000338, 0xFFFF),
                    (0xF3010304, 0xFFFF),
                    (0xF3010344, 0xFFFF),
                    (0xF500E000, 2),
                ])
                self.assertEqual(vm.mem_read(done_va, 1)[0], 1)
            else:
                self.assertEqual(writes, [])

    def test_f400x_pure_leaf_init_and_accessors_in_unicorn(self) -> None:
        img = self.image
        stack, sent = 0x10003000, 0x10004000
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        vm.mem_map(0x639D3000, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(0x639D3000, img[0x639D3000 - BASE:0x639D4000 - BASE])
        for dp in (0x63E2A000, 0x644D1000, 0x645A2000, 0x645A3000, 0x645A6000,
                   0x645A8000, 0x645AB000, 0x645AC000):
            vm.mem_map(dp, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
            vm.mem_write(dp, img[dp - BASE:min(len(img), dp - BASE + 0x1000)].ljust(0x1000, b"\x00"))
        for mp in (0xF4000000, 0xF4001000, 0xF4004000, 0xF4005000, 0xF4006000):
            vm.mem_map(mp, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(stack, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(sent, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)

        def call(entry: int, r0: int = 0, r1: int = 0, r2: int = 0) -> int:
            vm.reg_write(arm.UC_ARM_REG_R0, r0)
            vm.reg_write(arm.UC_ARM_REG_R1, r1)
            vm.reg_write(arm.UC_ARM_REG_R2, r2)
            vm.reg_write(arm.UC_ARM_REG_SP, stack + 0x800)
            vm.reg_write(arm.UC_ARM_REG_LR, sent | 1)
            vm.emu_start(entry | 1, sent, count=100)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), sent)
            return vm.reg_read(arm.UC_ARM_REG_R0)

        call(0x639D35EC, 0x111, 0x222, 0x778899AA)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF4005000, 4)))[0], 0x778899AA)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0x644D1A30, 4)))[0], 0xF4006000)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0x644D1A34, 4)))[0], 0xF4001000)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0x644D1A44, 4)))[0], 0xF4005000)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0x644D1A48, 4)))[0], 0xF4005000)

        call(0x639D36BC)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF4001004, 4)))[0], 5)
        call(0x639D36D8)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF4001004, 4)))[0], 0)

        for ch in range(4):
            call(0x639D3728, ch)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF4004000 + 4 * ch, 4)))[0], 0x80000000)
        call(0x639D377C)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF4004000, 4)))[0], 0x40000000)

        vm.mem_write(0xF4004208, struct.pack("<I", 0xABCD0001))
        vm.mem_write(0xF4004200, struct.pack("<I", 0xABCD0002))
        self.assertEqual(call(0x639D3798, 0), 0xABCD0001)
        self.assertEqual(call(0x639D3798, 1), 0xABCD0002)

        vm.mem_write(0xF4004204, struct.pack("<I", 0xFFFF0000))
        call(0x639D37B0, 0x00FF00FF, 0x12345678)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF4004204, 4)))[0], 0xFF340078)

    def test_f3200000_dgimbase_binders_and_four_setters_in_unicorn(self) -> None:
        img = self.image
        scratch, stack, sent = 0x10000000, 0x10020000, 0x10022000
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        for cp in (0x6375E000, 0x63CBB000, 0x63CBE000, 0x63CC0000, 0x63CCD000, 0x63CCE000, 0x63CCF000):
            vm.mem_map(cp, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
            vm.mem_write(cp, img[cp - BASE:cp - BASE + 0x1000])
        vm.mem_map(scratch, 0x10000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(stack, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        for mp in range(0xF3200000, 0xF3218000, 0x1000):
            vm.mem_map(mp, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(sent, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)

        def call(entry: int, r0: int = 0, r1: int = 0, r2: int = 0) -> None:
            vm.reg_write(arm.UC_ARM_REG_R0, r0)
            vm.reg_write(arm.UC_ARM_REG_R1, r1)
            vm.reg_write(arm.UC_ARM_REG_R2, r2)
            vm.reg_write(arm.UC_ARM_REG_SP, stack + 0x1800)
            vm.reg_write(arm.UC_ARM_REG_LR, sent | 1)
            vm.emu_start(entry | 1, sent, count=8000)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), sent)

        obj, param, subobj = scratch + 0x400, scratch + 0x200, scratch + 0x100
        vm.mem_write(param, struct.pack("<4I", 0x56781234, 0, 2, 0))
        call(0x6375E3B0, obj, 0, 0)
        self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(obj + 0x4E4, 4)))[0], 0xF3200000)
        call(0x6375E3F8, obj, param, 2)

        vm.mem_write(subobj + 4, struct.pack("<I", 0xF3200000))
        vm.mem_write(param, struct.pack("<8H", 0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0x6666, 0x7777, 0x8888))
        expected = {
            0x63CCD73A: (0x684, 0x44448888),
            0x63CCE0DC: (0x784, 0x11112222),
            0x63CCD702: (0xA84, 0x11112222),
            0x63CCE0BE: (0xB84, 0x11112222),
        }
        for setter, (off, want) in expected.items():
            call(setter, subobj, param)
            self.assertEqual(struct.unpack("<I", bytes(vm.mem_read(0xF3200000 + off, 4)))[0], want)


if __name__ == "__main__":
    unittest.main()
