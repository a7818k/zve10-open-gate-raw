"""E8158: the read-only bofwatch sampler and the first timed ILCE-6400 bof trace.

Three layers:

* Source checks (always): `tools/native_camera/bofwatch_readonly.c` opens /dev/mem only
  O_RDONLY|O_SYNC, maps only PROT_READ, and uses only the declared syscalls.
* Emulator check (when the built helper is present at
  `artifacts/hardware/bofwatch/bofwatch` with the pinned SHA-256): the ARM binary runs
  in Unicorn with emulated syscalls and fake register pages. It makes zero stores into
  device memory, maps every page PROT_READ, writes only its own output files, and
  records a simulated flag change.
* Trace checks (always, on the committed summary; plus a re-summary when the raw trace
  `artifacts/hardware/bofwatch/bofwatch-run1.bin` is present): the bof word stays 0
  across the whole 89 s physical run, and the DFE acquire transition is recorded.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
import unittest
from pathlib import Path

from tools.research import bofwatch_summary as bs

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tools/native_camera/bofwatch_readonly.c"
BINARY = ROOT / "artifacts/hardware/bofwatch/bofwatch"
BINARY_SHA256 = "391031a7debd887618674f151247d0f64ab415753bcf58a95e916b85e8e87c2b"
SUMMARY = ROOT / "docs/dfeout-map/live-bofwatch-run1.json"
RAW = ROOT / "artifacts/hardware/bofwatch/bofwatch-run1.bin"
RAW_SHA256 = "cb262cd41e8c88c749ddd8e010f4dae834bafb735e72cb2582e27069327cc0b0"
PAGES = [0xFC0A0000, 0xFC0A1000, 0xFC0A7000, 0xFC0A9000, 0xFC080000]


class SourceIsReadOnly(unittest.TestCase):
    def setUp(self) -> None:
        self.src = SOURCE.read_text(encoding="utf-8")

    def test_device_memory_is_opened_and_mapped_read_only(self) -> None:
        self.assertIn("sys3(SYS_open, (u32)devmem, O_RDONLY | O_SYNC, 0)", self.src)
        mmaps = re.findall(r"sys6\(SYS_mmap2,[^;]*;", self.src)
        self.assertEqual(len(mmaps), 1)
        self.assertIn("PROT_READ, MAP_SHARED", mmaps[0])
        self.assertNotIn("PROT_WRITE", self.src)
        self.assertNotIn("O_RDWR", self.src)

    def test_only_declared_syscalls(self) -> None:
        used = set(re.findall(r"SYS_([a-z_0-9]+)", self.src))
        self.assertEqual(used, {"exit", "fork", "write", "open", "close", "setsid", "nanosleep", "mmap2", "clock_gettime"})

    def test_sampled_pages(self) -> None:
        listed = [int(x, 16) for x in re.findall(r"0x(FC0[0-9A-F]{5})u", self.src.split("static const u32 pages[5]")[1].split(";")[0])]
        self.assertEqual(listed, PAGES)


@unittest.skipUnless(BINARY.is_file(), "built bofwatch helper not present (see the build line in the source)")
class BinaryIsReadOnlyInEmulator(unittest.TestCase):
    def test_emulated_run(self) -> None:
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_INTR, UC_HOOK_MEM_WRITE
        from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                                       UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R7, UC_ARM_REG_SP)
        blob = BINARY.read_bytes()
        self.assertEqual(hashlib.sha256(blob).hexdigest(), BINARY_SHA256)
        entry, phoff = struct.unpack_from("<II", blob, 0x18)
        phentsize, phnum = struct.unpack_from("<HH", blob, 0x2A)
        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        for i in range(phnum):
            ptype, off, vaddr, _pa, filesz, memsz, _fl, _al = struct.unpack_from("<8I", blob, phoff + i * phentsize)
            if ptype == 1:
                base = vaddr & ~0xFFF
                mu.mem_map(base, ((vaddr + memsz + 0xFFF) & ~0xFFF) - base)
                mu.mem_write(vaddr, blob[off:off + filesz])
        stack = 0x70000000
        mu.mem_map(stack - 0x10000, 0x10000)
        argv, ptrs, at = [b"bofwatch", b"2", b"500"], [], stack - 0x100
        for a in argv:
            mu.mem_write(at, a + b"\0"); ptrs.append(at); at += len(a) + 1
        sp = stack - 0x400
        mu.mem_write(sp, struct.pack("<I", len(argv)) + b"".join(struct.pack("<I", p) for p in ptrs) + bytes(8))
        mu.reg_write(UC_ARM_REG_SP, sp)
        dev = {page: 0x50000000 + 0x1000 * i for i, page in enumerate(PAGES)}
        for v in dev.values():
            mu.mem_map(v, 0x1000)
        stores: list[int] = []
        mu.hook_add(UC_HOOK_MEM_WRITE, lambda uc, a, addr, s, v, u: stores.append(addr), begin=0x50000000, end=0x50004FFF)
        state = {"fd": 3, "now": [100, 0], "ticks": 0}
        fds: dict[int, str] = {}
        files: dict[str, bytes] = {}
        prots: list[int] = []
        opens: list[tuple[str, int]] = []
        unexpected: list[int] = []

        def cstr(a: int) -> str:
            out = b""
            while (c := bytes(mu.mem_read(a, 1))) != b"\0":
                out += c; a += 1
            return out.decode()

        def on_svc(uc, _intno, _ud):
            n = uc.reg_read(UC_ARM_REG_R7)
            a = [uc.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5)]
            ret = 0
            if n == 5:
                name = cstr(a[0]); opens.append((name, a[1])); ret = state["fd"]; fds[ret] = name
                files.setdefault(name, b""); state["fd"] += 1
            elif n == 192:
                prots.append(a[2]); ret = dev[a[5] << 12]
            elif n == 4:
                files[fds[a[0]]] += bytes(uc.mem_read(a[1], a[2])); ret = a[2]
            elif n == 263:
                uc.mem_write(a[1], struct.pack("<II", *state["now"]))
            elif n == 162:
                _s, ns = struct.unpack("<II", bytes(uc.mem_read(a[0], 8)))
                tot = state["now"][1] + ns
                state["now"] = [state["now"][0] + tot // 1_000_000_000, tot % 1_000_000_000]
                state["ticks"] += 1
                if state["ticks"] == 1000:  # host-side fixture: latch the simulated flag
                    uc.mem_write(dev[0xFC0A1000] + 0x3DC, struct.pack("<I", 1))
            elif n == 1:
                uc.emu_stop(); return
            elif n not in (2, 6, 66):
                unexpected.append(n); uc.emu_stop(); return
            uc.reg_write(UC_ARM_REG_R0, ret & 0xFFFFFFFF)

        mu.hook_add(UC_HOOK_INTR, on_svc)
        mu.emu_start(entry, 0xFFFFFFFF, count=50_000_000)
        self.assertEqual(unexpected, [])
        self.assertEqual(stores, [])
        self.assertEqual(prots, [1] * 5)
        self.assertEqual(dict(opens), {"/tmp_bt/bofwatch.bin": 0o1101, "/dev/mem": 0o10000, "/tmp_bt/bofwatch.done": 0o1101})
        self.assertEqual(files["/dev/mem"], b"")
        recs = bs.parse(files["/tmp_bt/bofwatch.bin"])["records"]
        flags = [r[4 + 2] for r in recs]
        self.assertEqual(flags[0], 0)
        self.assertEqual(flags[-1], 1)


class PhysicalTrace(unittest.TestCase):
    def setUp(self) -> None:
        self.s = json.loads(SUMMARY.read_text(encoding="utf-8"))

    def test_bof_stayed_clear_for_the_whole_run(self) -> None:
        bof = self.s["registers"]["lnksgc0_bof"]
        self.assertEqual(bof["address"], "0xfc0a13dc")
        self.assertEqual((bof["distinct"], bof["changes"]), (1, 0))
        self.assertEqual(bof["values"], {"0x0": self.s["records"]})
        self.assertEqual(self.s["status"], 0)
        self.assertGreater(self.s["span_s"], 89.0)

    def test_acquire_transition_and_frame_cycles_were_recorded(self) -> None:
        acq = self.s["acquire_transition"]
        self.assertEqual((acq["before"]["dfetop_enables"], acq["after"]["dfetop_enables"]), ("0x160", "0x172"))
        self.assertEqual((acq["before"]["dfetop_mwrap_control"], acq["after"]["dfetop_mwrap_control"]), ("0x0", "0x11"))
        self.assertEqual((acq["after"]["lnksgc0_enable"], acq["after"]["mwrap0_enable"]), ("0x1", "0x1"))
        regs = self.s["registers"]
        self.assertGreater(regs["lnksgc0_start"]["changes"], 1000)
        self.assertGreater(regs["mwrap0_0x44"]["distinct"], 1000)
        self.assertEqual(regs["rdcw0_aif_arm"]["values"], {"0x0": self.s["records"]})

    @unittest.skipUnless(RAW.is_file(), "raw trace not present")
    def test_summary_matches_the_raw_trace(self) -> None:
        raw = RAW.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), RAW_SHA256)
        self.assertEqual(bs.summarize(raw, self.s["label"]), self.s)


if __name__ == "__main__":
    unittest.main()
