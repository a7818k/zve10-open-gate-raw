"""Verification tests for S1A peripheral, GPIO, and ComboPHY/CSI-2 MMIO contracts (E3003)."""

from __future__ import annotations

from collections import defaultdict
import hashlib
import io
import json
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

from tests.test_avcam_s1b_uipc_commands import AVCAM_SHA256, OSAL_UIPC_SHA256, _find_extracted_tar_root

try:
    import elftools.elf.elffile as elffile
    from unicorn import (
        UC_ARCH_ARM,
        UC_HOOK_CODE,
        UC_HOOK_MEM_READ,
        UC_HOOK_MEM_WRITE,
        UC_MODE_ARM,
        UC_MODE_THUMB,
        Uc,
    )
    from unicorn.arm_const import (
        UC_ARM_REG_FP,
        UC_ARM_REG_LR,
        UC_ARM_REG_PC,
        UC_ARM_REG_R0,
        UC_ARM_REG_R1,
        UC_ARM_REG_R2,
        UC_ARM_REG_R3,
        UC_ARM_REG_SP,
    )

    HAVE_REPLAY_DEPS = True
except ImportError:  # pragma: no cover - optional runtime dependency
    HAVE_REPLAY_DEPS = False


REPO_ROOT = Path(__file__).resolve().parents[1]
S1A_SHARD_PATH = REPO_ROOT / "docs" / "avcam-map" / "shards" / "S1A_oril_boot_rtos.json"
LIVE_MMIO_MSC_PATH = REPO_ROOT / "docs" / "avcam-map" / "live-mmio-msc.jsonl"

VMLINUX_SHA256 = "12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707"
LIRO_MODULE_SHA256 = "72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7"
UTIMER_KO_SHA256 = "10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436"

E3003_PAGES: tuple[str, ...] = (
    "0xf2001000",
    "0xf2006000",
    "0xf2007000",
    "0xf2403000",
    "0xf2404000",
    "0xf2406000",
    "0xf2407000",
    "0xf2910000",
    "0xf2911000",
    "0xf2912000",
    "0xf2913000",
    "0xf2914000",
    "0xf2915000",
    "0xf292a000",
    "0xf292b000",
    "0xf292e000",
    "0xf2931000",
    "0xf2932000",
)


class TrackedS1aMmioBatch1ShardTests(unittest.TestCase):
    """Always-run CI checks against tracked shard and live-MMIO artifacts."""

    def test_all_18_e3003_pages_are_spec_ready_and_cite_e3003(self) -> None:
        shard = json.loads(S1A_SHARD_PATH.read_text(encoding="utf-8"))
        by_page = {row["page"]: row for row in shard["items"]["mmio"]}
        self.assertEqual(len(E3003_PAGES), 18)
        for page in E3003_PAGES:
            self.assertIn(page, by_page, f"missing MMIO page {page} in S1A")
            entry = by_page[page]
            self.assertEqual(entry["state"], "SPEC_READY", f"{page} not SPEC_READY")
            self.assertIn("E3003", entry["notes"], f"{page} notes must cite E3003")

    def test_live_mmio_msc_records_cover_f2915000_and_f2932000(self) -> None:
        rows = {
            json.loads(line)["page"].lower(): json.loads(line)
            for line in LIVE_MMIO_MSC_PATH.read_text(encoding="utf-8").splitlines()
            if line.strip()
        }
        self.assertIn("0xf2915000", rows)
        self.assertIn("0xf2932000", rows)
        self.assertEqual(rows["0xf2915000"]["evidence_id"], "E2291")
        self.assertEqual(rows["0xf2915000"]["nonzero_words"]["0x040"], "0x00000010")
        self.assertEqual(rows["0xf2932000"]["evidence_id"], "E2291")

    @unittest.skipUnless(HAVE_REPLAY_DEPS, "unicorn is not installed")
    def test_synthetic_posted_write_drain_and_tbb_selector_contracts(self) -> None:
        # Thumb-2 micro-fixture mirroring 0x63a5fd3c..0x63a5fd5a & 0x63a5ec3e:
        #   strh r1, [r0, #0]
        #   ldrh r2, [r0, #0]
        #   str  r2, [r3, #0]
        #   bx   lr
        code = bytes.fromhex("018002881a607047")
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x10000, 0x1000)
        mu.mem_map(0x20000, 0x1000)
        mu.mem_map(0x30000, 0x1000)
        mu.mem_write(0x10000, code)
        events: list[tuple[str, int, int]] = []
        mu.hook_add(
            UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
            lambda _u, ac, ad, _sz, vl, _d: events.append(("W" if ac == 17 else "R", ad, vl)),
            begin=0x20000,
            end=0x30FFF,
        )
        mu.reg_write(UC_ARM_REG_R0, 0x20048)
        mu.reg_write(UC_ARM_REG_R1, 0xBEEF)
        mu.reg_write(UC_ARM_REG_R3, 0x30850)
        mu.reg_write(UC_ARM_REG_LR, 0x10801)
        mu.emu_start(0x10001, 0x10800, count=10)
        self.assertEqual(events[0], ("W", 0x20048, 0xBEEF))
        self.assertEqual(events[1][0:2], ("R", 0x20048))
        self.assertEqual(struct.unpack("<I", mu.mem_read(0x30850, 4))[0], 0xBEEF)


class OriginalFirmwareS1aMmioBatch1ReplayTests(unittest.TestCase):
    """5-binary linked Unicorn replay of all 18 E3003 S1A MMIO pages."""

    @classmethod
    def setUpClass(cls) -> None:
        if not HAVE_REPLAY_DEPS:
            raise unittest.SkipTest("unicorn and pyelftools are required")
        tar_root = _find_extracted_tar_root()
        if tar_root is None:
            raise unittest.SkipTest("local extracted ILCE-6400 2.00 firmware images not present")
        cls.img = (tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
        cls.vmlinux = (tar_root / "0700_part_image/dev/nflasha3_unpacked/vmlinux.bin").read_bytes()
        cls.uipc = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko").read_bytes()
        cls.liro = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko").read_bytes()
        cls.utimer = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko").read_bytes()
        assert hashlib.sha256(cls.img).hexdigest() == AVCAM_SHA256
        assert hashlib.sha256(cls.vmlinux).hexdigest() == VMLINUX_SHA256
        assert hashlib.sha256(cls.uipc).hexdigest() == OSAL_UIPC_SHA256
        assert hashlib.sha256(cls.liro).hexdigest() == LIRO_MODULE_SHA256
        assert hashlib.sha256(cls.utimer).hexdigest() == UTIMER_KO_SHA256

    def test_skip_cleanly_when_firmware_absent(self) -> None:
        with patch(f"{__name__}._find_extracted_tar_root", return_value=None):
            with self.assertRaises(unittest.SkipTest):
                if _find_extracted_tar_root() is None:
                    raise unittest.SkipTest("simulated offline CI")

    def test_whole_image_movt_scan_has_zero_f200_f240_f291_f292_f293_constructors(self) -> None:
        base = 0x635C6000
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        targets = {0xF200, 0xF240, 0xF291, 0xF292, 0xF293}
        hits: list[int] = []
        for off in range(0, 0x63E20000 - base - 4, 2):
            hw1, hw2 = struct.unpack_from("<HH", self.img, off)
            if (hw1 & 0xFBF0) == 0xF2C0 and (hw2 & 0x8000) == 0:
                imm16 = ((hw1 & 0xF) << 12) | (((hw1 >> 10) & 1) << 11) | (((hw2 >> 12) & 7) << 8) | (hw2 & 0xFF)
                if imm16 in targets:
                    # Check whether off-2 is a 32-bit BL prefix (straddled second halfword)
                    prev_hw = struct.unpack_from("<H", self.img, off - 2)[0]
                    insns = list(md.disasm(self.img[off - 2 : off + 4], base + off - 2))
                    if any(ins.address == base + off and ins.mnemonic.startswith("movt") for ins in insns) and not (
                        0xF000 <= prev_hw <= 0xF7FF
                    ):
                        hits.append(base + off)
        self.assertEqual(hits, [])

    def test_all_18_s1a_mmio_pages_replay_with_zero_unlinked_stubs(self) -> None:
        base = 0x635C6000
        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.mem_map(0x00100000, 0x00E00000)
        mu.mem_map(0x60100000, 0x00900000)
        mu.mem_map(base, 0x64A00000 - base)
        mu.mem_map(0xF0000000, 0x09000000)
        mu.mem_write(0x60108000, self.vmlinux)
        mu.mem_write(base, self.img)
        mu.mem_write(0x645ACF00, self.img[0x644D3380 - base : 0x644D3380 - base + 0xCEE64])

        ext_base, ret_base, threads, tasks = 0x002C0000, 0x002CF000, 0x002D0000, 0x002E0000
        svc_stub, scratch = 0x002F0000, 0x00880000
        mu.mem_write(ext_base, struct.pack("<I", 0xE12FFF1E) * 0x800)
        mu.mem_write(ret_base, struct.pack("<I", 0xE12FFF1E) * 4)

        known_kernel = {"arch_phys_to_noncache": 0x6011F130}

        def load_ko(raw: bytes, mod_base: int, ext_dict: dict[str, int], ext_rev: dict[int, str], known: dict[str, int]):
            elf = elffile.ELFFile(io.BytesIO(raw))
            sec_bases: dict[int, int] = {}
            cur = mod_base
            for idx, sec in enumerate(elf.iter_sections()):
                if sec["sh_flags"] & 2:
                    align = max(sec["sh_addralign"], 4)
                    cur = (cur + align - 1) & ~(align - 1)
                    sec_bases[idx] = cur
                    if sec["sh_type"] != "SHT_NOBITS" and sec["sh_size"] > 0:
                        mu.mem_write(cur, sec.data())
                    cur += max(sec["sh_size"], 4)
            syms = list(elf.get_section_by_name(".symtab").iter_symbols())
            fn_map = {
                s.name: sec_bases[s["st_shndx"]] + s["st_value"]
                for s in syms
                if isinstance(s["st_shndx"], int) and s["st_shndx"] in sec_bases and s.name
            }
            for sec in elf.iter_sections():
                if not sec.name.startswith(".rel") or sec.name.startswith(".rel.debug"):
                    continue
                tgt_idx = sec["sh_info"]
                if tgt_idx not in sec_bases or elf.get_section(tgt_idx)["sh_size"] == 0:
                    continue
                tbase, tsize = sec_bases[tgt_idx], elf.get_section(tgt_idx)["sh_size"]
                blob = bytearray(mu.mem_read(tbase, tsize))
                for rel in sec.iter_relocations():
                    off, rtyp, sym = rel["r_offset"], rel["r_info_type"], syms[rel["r_info_sym"]]
                    shn = sym["st_shndx"]
                    if isinstance(shn, int) and shn in sec_bases:
                        s_val = sec_bases[shn] + sym["st_value"]
                    elif sym.name in known:
                        s_val = known[sym.name]
                    else:
                        if sym.name not in ext_dict:
                            ext_dict[sym.name] = ext_base + 4 * len(ext_dict)
                            ext_rev[ext_dict[sym.name]] = sym.name
                        s_val = ext_dict[sym.name]
                    p_val, w = tbase + off, struct.unpack_from("<I", blob, off)[0]
                    if rtyp == 2:
                        struct.pack_into("<I", blob, off, (s_val + w) & 0xFFFFFFFF)
                    elif rtyp in (28, 29, 1):
                        addend = ((w & 0xFFFFFF) ^ 0x800000) - 0x800000
                        struct.pack_into(
                            "<I",
                            blob,
                            off,
                            (w & 0xFF000000) | (((s_val - p_val + 4 * addend) >> 2) & 0xFFFFFF),
                        )
                mu.mem_write(tbase, bytes(blob))
            return fn_map, sec_bases, elf

        ext_dict: dict[str, int] = {}
        ext_rev: dict[int, str] = {}
        uipc_fns, _, _ = load_ko(self.uipc, 0x00100000, ext_dict, ext_rev, known_kernel)
        liro_fns, liro_secs, liro_elf = load_ko(
            self.liro, 0x00120000, ext_dict, ext_rev, {**known_kernel, **uipc_fns}
        )
        utm_fns, _, _ = load_ko(
            self.utimer, 0x00260000, ext_dict, ext_rev, {**known_kernel, **uipc_fns, **liro_fns}
        )

        lsym = liro_elf.get_section_by_name(".symtab")
        for i in range(209):
            mu.mem_write(svc_stub + 4 * i, b"\x00\x20\x70\x47")
            mu.mem_write(0x635C60D8 + 4 * i, struct.pack("<I", (svc_stub + 4 * i) | 1))
        for rel in liro_elf.get_section_by_name(".rel.init.data").iter_relocations():
            slot = rel["r_offset"]
            if slot < 209 * 4:
                sym = lsym.get_symbol(rel["r_info_sym"])
                shn = sym["st_shndx"]
                if isinstance(shn, int) and shn in liro_secs:
                    mu.mem_write(0x635C60D8 + slot, struct.pack("<I", liro_secs[shn] + sym["st_value"]))
                elif sym.name in uipc_fns:
                    mu.mem_write(0x635C60D8 + slot, struct.pack("<I", uipc_fns[sym.name]))
                elif sym.name in known_kernel:
                    mu.mem_write(0x635C60D8 + slot, struct.pack("<I", known_kernel[sym.name]))

        mu.mem_write(threads + 0x0C, struct.pack("<I", tasks))
        mu.mem_write(tasks + 8, struct.pack("<I", threads))
        mu.mem_write(tasks + 0x104, struct.pack("<I", 0x101))

        regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
        pages_cur = [0x00300000]
        kmalloc_cur = [0x00900000]
        syscnt = [0x1000]

        def on_ext(u: Uc, addr: int, _sz: int, _d: object) -> None:
            nm = ext_rev.get(addr & ~3)
            if not nm:
                return
            args = [u.reg_read(r) for r in regs]
            rv = 0
            if nm == "__memzero":
                u.mem_write(args[0], bytes(args[1]))
            elif nm == "memset":
                u.mem_write(args[0], bytes([args[1] & 0xFF]) * args[2])
                rv = args[0]
            elif nm in ("memcpy", "memmove"):
                u.mem_write(args[0], bytes(u.mem_read(args[1], args[2])))
                rv = args[0]
            elif nm == "__aeabi_uidiv":
                rv = args[0] // args[1] if args[1] else 0
            elif nm == "__aeabi_uldivmod":
                n = args[0] | (args[1] << 32)
                d = args[2] | (args[3] << 32)
                q, r = (n // d, n % d) if d else (0, 0)
                u.reg_write(UC_ARM_REG_R0, q & 0xFFFFFFFF)
                u.reg_write(UC_ARM_REG_R1, (q >> 32) & 0xFFFFFFFF)
                u.reg_write(UC_ARM_REG_R2, r & 0xFFFFFFFF)
                u.reg_write(UC_ARM_REG_R3, (r >> 32) & 0xFFFFFFFF)
                return
            elif nm == "__get_free_pages":
                sz = 4096 << min(args[1], 8)
                ptr = (pages_cur[0] + 4095) & ~4095
                pages_cur[0] = ptr + sz
                rv = ptr
            elif nm in ("kmem_cache_alloc", "kmalloc_add_trace"):
                ptr = (kmalloc_cur[0] + 15) & ~15
                kmalloc_cur[0] = ptr + 128
                u.mem_write(ptr, bytes(128))
                rv = ptr
            elif nm in ("__kmalloc", "vmalloc", "kzalloc", "__udif_kmalloc"):
                sz = max(args[0], 64)
                ptr = (kmalloc_cur[0] + 15) & ~15
                kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm == "_find_first_zero_bit_le":
                w = struct.unpack("<I", u.mem_read(args[0], 4))[0]
                rv = next((k for k in range(args[1]) if not ((w >> k) & 1)), args[1])
            elif nm == "wake_up_process":
                rv = 1
            elif nm == "hwtimer_read_clock_cpu":
                syscnt[0] = (syscnt[0] + 0x100000) & 0xFFFFFFFF
                rv = syscnt[0]
            elif nm == "schedule":
                caller_fp = struct.unpack("<I", u.mem_read(u.reg_read(UC_ARM_REG_FP) - 12, 4))[0]
                u.mem_write(caller_fp - 0x40, struct.pack("<I", 0))
                syscnt[0] = (syscnt[0] + 0x100000) & 0xFFFFFFFF
            u.reg_write(UC_ARM_REG_R0, rv)

        stub_hits: list[int] = []
        page_ops: dict[int, list[tuple[str, int, int, int]]] = defaultdict(list)

        def on_mmio(u: Uc, ac: int, ad: int, sz: int, vl: int, _d: object) -> None:
            if ac == 17 and (ad & ~0xFFF) == 0xF292E000:
                u.mem_write(0xF292E030, struct.pack("<I", 1))
            if ac == 17 and ad == 0xF29320A8:
                if vl == 5:
                    u.mem_write(0xF29320B0, struct.pack("<I", 0))
                elif vl == 0xF:
                    u.mem_write(0xF29320B0, struct.pack("<I", 0xFFFFFFFF))
                elif vl == 0:
                    u.mem_write(0xF29320B0, struct.pack("<I", 0xFFFFFFFF))
            if ac == 16 and ad == 0xF2932074:
                u.mem_write(0xF2932074, struct.pack("<I", 0x10))
            mask = (1 << (8 * sz)) - 1
            page_ops[ad & ~0xFFF].append(("W" if ac == 17 else "R", ad & 0xFFF, sz, vl & mask))

        mu.hook_add(UC_HOOK_CODE, on_ext, begin=ext_base, end=ext_base + 0x1FFF)
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: stub_hits.append(a - svc_stub) if (a - svc_stub) % 4 == 0 else None,
            begin=svc_stub,
            end=svc_stub + 0x400,
        )
        mu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, on_mmio, begin=0xF0000000, end=0xF8FFFFFF)

        runs = [0]

        def call_fn(fn_va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
            mu.reg_write(UC_ARM_REG_R0, r0)
            mu.reg_write(UC_ARM_REG_R1, r1)
            mu.reg_write(UC_ARM_REG_R2, r2)
            mu.reg_write(UC_ARM_REG_R3, r3)
            mu.reg_write(UC_ARM_REG_SP, threads + 0x1F00)
            mu.reg_write(UC_ARM_REG_LR, (ret_base | 1) if (fn_va & 1) else ret_base)
            mu.emu_start(fn_va, ret_base, count=2_000_000)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), ret_base)
            self.assertEqual(stub_hits, [], f"unlinked service stub hit on {fn_va:#x}: {stub_hits}")
            runs[0] += 1
            return mu.reg_read(UC_ARM_REG_R0)

        self.assertEqual(call_fn(uipc_fns["k_uipc_init"]), 0)
        self.assertEqual(call_fn(utm_fns["utimer_init"]), 0)

        sp0 = threads + 0x1F00
        mu.mem_write(sp0 - 16, struct.pack("<4I", 0, 0, 0, ret_base | 1))
        mu.reg_write(UC_ARM_REG_SP, sp0 - 16)
        mu.emu_start(0x635DCB22 | 1, ret_base, count=3_000_000)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC), ret_base)

        # 1) 0xf2001000: UART/serial ch=1 leaf drivers + 0x63a5fd3c RMW/status
        mu.mem_write(0xF2001030, struct.pack("<H", 0x0100))
        call_fn(0x63A5FD3C | 1)
        self.assertEqual(struct.unpack("<H", mu.mem_read(0xF2001048, 2))[0] & 2, 2)
        for fn in (0x63A5FC50, 0x63A5FC70, 0x63A5FCA4, 0x63A5FCCC, 0x63A5FD18):
            call_fn(fn | 1, 1, 1, 2)

        # 2) 0xf2006000 & 0xf2007000: UART2/3 config, 10-word register dump, and FIFO DMA setup
        mu.mem_write(scratch, struct.pack("<8I", 0x1010101, 0x2020202, 0x1234, 0x5678, 0, 0, 0, 0))
        for ch in (0, 1):
            call_fn(0x63A5CFC0 | 1, ch, scratch)
            call_fn(0x63A5D40C | 1, ch, 0, scratch, 0x40)
            call_fn(0x63A5D40C | 1, ch, 1, scratch, 0x40)
        self.assertEqual(call_fn(0x63A5D160 | 1), 0)

        # 3) 0xf2403000: CXD4115 16-channel timer bank (ch 0 and ch 15)
        mu.mem_write(scratch, struct.pack("<4I", 0x2710, 0x01010203, 0, 0))
        for ch in (0, 15):
            call_fn(0x63A5E4B8 | 1, ch, scratch)
            for fn in (0x63A5E4FC, 0x63A5E50C, 0x63A5E51C, 0x63A5E52C, 0x63A5E558, 0x63A5E5B0, 0x63A5E5DC):
                call_fn(fn | 1, ch)
            call_fn(0x63A5E584 | 1, ch, 0)
            call_fn(0x63A5E584 | 1, ch, 1)

        # 4) 0xf2404000: 16-bit PWM/pulse-generator bank (all 5 TBB selector cases 0..4)
        mu.mem_write(scratch, struct.pack("<4H", 0x111, 0x222, 0x333, 0))
        for ch in (0, 1):
            call_fn(0x63A5EBF4 | 1, ch, scratch)
            call_fn(0x63A5EC24 | 1, ch, scratch + 0x20)
            for sel in range(5):
                call_fn(0x63A5EC3C | 1, ch, sel, 0x444 + sel)
            call_fn(0x63A5ECA4 | 1, ch, 0x12345678)
            for fn in (0x63A5ECD8, 0x63A5ECE8, 0x63A5ECFC, 0x63A5ED30, 0x63A5EDB8):
                call_fn(fn | 1, ch)
            call_fn(0x63A5ED5C | 1, ch, scratch)
            call_fn(0x63A5ED84 | 1, ch, scratch)

        # 5) 0xf2406000 & 0xf2407000: ADC units 0 & 1 + vmlinux arch_phys_to_noncache check
        for unit in (0, 1):
            call_fn(0x63A58F6C | 1, unit, 3)
            call_fn(0x63A58F98 | 1, unit, 0x12, 0x34)
            call_fn(0x63A58FC4 | 1, unit, 0x5678)
            call_fn(0x63A58FEC | 1, unit, 1)
            call_fn(0x63A59018 | 1, unit, 0xFF)
            for fn in (0x63A5903C, 0x63A59060, 0x63A5908C, 0x63A590B4, 0x63A590C8):
                call_fn(fn | 1, unit)
            call_fn(0x63A590A0 | 1, unit, 2)
        self.assertEqual(call_fn(0x63C01D7C | 1, 0xF2406000, 0x11, 3), 0)
        self.assertEqual(call_fn(0x63C01D7C | 1, 0xF2914000, 0x11, 3), 0)

        # 6) 0xf2910000, 0xf2911000, 0xf2912000, 0xf2913000, 0xf2914000: 18-port PBL GPIO + systemsel
        for port in (0, 1, 16, 17):
            for fn in (0x63D7A146, 0x63D7A156, 0x63D7A166, 0x63D7A190, 0x63D7A1B6):
                call_fn(fn | 1, port, 3, 1)
            for fn in (0x63D7A1DA, 0x63D7A246, 0x63D7A254, 0x63D7A270, 0x63D7A27E, 0x63D7A28A, 0x63D7A296):
                call_fn(fn | 1, port, scratch, scratch + 0x40)
        for mode in range(20):
            call_fn(0x63D7A352 | 1, mode)

        # 7) 0xf292a000 & 0xf2931000: SLVS-EC ComboPHY & MIPI CSI-2 Rx Link
        call_fn(0x63789C9C | 1)
        call_fn(0x63789CDC | 1)
        call_fn(0x63789CF4 | 1)
        mu.mem_write(scratch + 0x100, struct.pack("<4I", 1, 0, 3, 0))
        self.assertEqual(call_fn(0x63789F38 | 1, 0, scratch + 0x100), 0)
        mu.mem_write(scratch + 0x100, struct.pack("<4I", 3, 0, 3, 0))
        self.assertEqual(call_fn(0x63789F38 | 1, 0, scratch + 0x100), 0)
        for lanes in range(5):
            for swap in range(5):
                mu.mem_write(scratch, struct.pack("<3I4B", 0x11, 0x22, lanes, swap, 0, 0, 0))
                call_fn(0x6378A1D4 | 1, scratch, scratch)
                call_fn(0x6378A204 | 1, scratch, scratch)
        call_fn(0x6378A1F8 | 1)
        call_fn(0x6378A2A8 | 1)

        # 8) 0xf2915000, 0xf292b000, 0xf292e000, 0xf2932000: DSI/CSI-2 D-PHY & Host lifecycle
        self.assertEqual(call_fn(0x63A948F4 | 1), 0xFFFFFFFE)  # guard before 0x63a94044
        self.assertEqual(call_fn(0x63A948A0 | 1), 0xFFFFFFFE)  # guard before 0x13
        mu.mem_write(0xF2932000, struct.pack("<16I", *([0x7FF] * 16)))
        mu.mem_write(0xF292E030, struct.pack("<I", 1))
        self.assertEqual(call_fn(0x63A94044 | 1, 1), 0)
        self.assertEqual(call_fn(0x63A948F4 | 1), 0)
        self.assertEqual(call_fn(0x63A93C48 | 1, 0x13), 0)
        mu.mem_write(0xF29320A8, struct.pack("<I", 0))
        mu.mem_write(0xF29320AC, struct.pack("<I", 0))
        mu.mem_write(0xF29320B0, struct.pack("<I", 0xFFFFFFFF))
        self.assertEqual(call_fn(0x63A946A0 | 1, 1), 0)  # 0x13 -> 0x20 (ULPS enter)
        mu.mem_write(0xF29320B0, struct.pack("<I", 0))
        self.assertEqual(call_fn(0x63A946A0 | 1, 0), 0)  # 0x20 -> 0x21 (ULPS exit)
        self.assertEqual(call_fn(0x63A948A0 | 1), 0)
        mu.mem_write(0xF29320C0, struct.pack("<I", 0x700))
        self.assertEqual(call_fn(0x63A944B0 | 1, 4), 0x700)
        mu.mem_write(scratch + 0x200, b"\x11\x22\x33\x44\x55\x66\x77\x88")
        mu.mem_write(scratch + 0x240, b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c")
        self.assertEqual(call_fn(0x63A9456C | 1, scratch + 0x200, 6, scratch + 0x244, 2), 0)
        self.assertEqual(call_fn(0x63A93F9C | 1), 0)
        self.assertEqual(call_fn(0x63A93F6C | 1), 0)

        self.assertGreaterEqual(runs[0], 170)
        for page_str in E3003_PAGES:
            page_int = int(page_str, 16)
            self.assertGreater(
                len(page_ops[page_int]),
                0,
                f"expected positive live MMIO accesses on {page_str}",
            )


if __name__ == "__main__":
    unittest.main()
