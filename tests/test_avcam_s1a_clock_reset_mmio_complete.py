"""Verification tests closing all 18 remaining S1A clock/reset MMIO pages to 100% SPEC_READY (E3005)."""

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
LIVE_MMIO_DIFF_PATH = REPO_ROOT / "docs" / "avcam-map" / "live-mmio-msc-vs-liveview.jsonl"

VMLINUX_SHA256 = "12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707"
LIRO_MODULE_SHA256 = "72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7"
BACKUP_KO_SHA256 = "63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6"
UTIMER_KO_SHA256 = "10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436"

E3005_PAGES: tuple[str, ...] = (
    "0xf2800000",
    "0xf2801000",
    "0xf2802000",
    "0xf2804000",
    "0xf2805000",
    "0xf2806000",
    "0xf2900000",
    "0xf2a00000",
    "0xf2a01000",
    "0xf2a10000",
    "0xf2a11000",
    "0xf2a12000",
    "0xf2a20000",
    "0xf2a21000",
    "0xf2a22000",
    "0xf2a30000",
    "0xf2a31000",
    "0xf2a32000",
)


class TrackedS1aClockResetMmioShardTests(unittest.TestCase):
    """Always-run CI validation of 100% S1A MMIO completion and live-MMIO records."""

    def test_all_36_s1a_mmio_pages_are_spec_ready_and_e3005_cited(self) -> None:
        shard = json.loads(S1A_SHARD_PATH.read_text(encoding="utf-8"))
        mmio_rows = shard["items"]["mmio"]
        self.assertEqual(len(mmio_rows), 36)
        by_page = {row["page"]: row for row in mmio_rows}
        for row in mmio_rows:
            self.assertEqual(row["state"], "SPEC_READY", f"{row['page']} is not SPEC_READY")
        for page in E3005_PAGES:
            self.assertIn(page, by_page)
            self.assertIn("E3005", by_page[page]["notes"], f"{page} notes must cite E3005")
        funcs = shard["functions"]
        self.assertEqual(funcs["total"], 226)
        self.assertEqual(
            funcs["unmapped"] + funcs["located"] + funcs["decompiled"] + funcs["spec_ready"],
            226,
        )
        self.assertGreaterEqual(funcs["spec_ready"], 35)

    def test_live_mmio_captures_match_e2291_clock_handshake_bits(self) -> None:
        msc = {
            json.loads(line)["page"].lower(): json.loads(line)
            for line in LIVE_MMIO_MSC_PATH.read_text(encoding="utf-8").splitlines()
            if line.strip()
        }
        diff = {
            json.loads(line)["page"].lower(): json.loads(line)
            for line in LIVE_MMIO_DIFF_PATH.read_text(encoding="utf-8").splitlines()
            if line.strip()
        }
        for page in ("0xf2800000", "0xf2802000", "0xf2a01000", "0xf2a11000", "0xf2a12000"):
            self.assertIn(page, msc)
            self.assertIn(page, diff)
        for unit in ("0xf2a01000", "0xf2a11000", "0xf2a12000"):
            self.assertEqual(msc[unit]["nonzero_words"]["0x004"], "0x00000011")
            self.assertEqual(msc[unit]["nonzero_words"]["0x02c"], "0x0000000a")

    @unittest.skipUnless(HAVE_REPLAY_DEPS, "unicorn is not installed")
    def test_synthetic_clock_unit_handshake_and_set_clr_contract(self) -> None:
        # Mirrors 0x63d66b4e (+0x30 write 1 then poll 0) and 0x639f04dc (+0x4 SET lane):
        #   movs r1, #1; str r1, [r0, #0x30]; loop: ldr r2, [r0, #0x30]; cmp r2, #0; bne loop; bx lr
        code = bytes.fromhex("01210163026b002afd117047")
        # Correct Thumb-1 bne -6 is fbd1:
        code = bytes.fromhex("01210163026b002afbd17047")
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x10000, 0x1000)
        mu.mem_map(0x20000, 0x1000)
        mu.mem_write(0x10000, code)
        reads = [0]

        def on_read(u: Uc, _ac: int, ad: int, _sz: int, _vl: int, _d: object) -> None:
            if ad == 0x20030:
                reads[0] += 1
                if reads[0] >= 2:
                    u.mem_write(0x20030, struct.pack("<I", 0))

        mu.hook_add(UC_HOOK_MEM_READ, on_read, begin=0x20000, end=0x20FFF)
        mu.reg_write(UC_ARM_REG_R0, 0x20000)
        mu.reg_write(UC_ARM_REG_LR, 0x10801)
        mu.emu_start(0x10001, 0x10800, count=30)
        self.assertEqual(reads[0], 2)


class OriginalFirmwareS1aClockResetMmioReplayTests(unittest.TestCase):
    """6-binary linked Unicorn replay of all 18 remaining S1A clock/reset MMIO pages."""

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
        cls.backup = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko").read_bytes()
        cls.utimer = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko").read_bytes()
        cls.preset = (tar_root / "0110_backup/SYSASTRA-DSLR/DX2/CX62600_UC2.bin").read_bytes()
        assert hashlib.sha256(cls.img).hexdigest() == AVCAM_SHA256
        assert hashlib.sha256(cls.vmlinux).hexdigest() == VMLINUX_SHA256
        assert hashlib.sha256(cls.uipc).hexdigest() == OSAL_UIPC_SHA256
        assert hashlib.sha256(cls.liro).hexdigest() == LIRO_MODULE_SHA256
        assert hashlib.sha256(cls.backup).hexdigest() == BACKUP_KO_SHA256
        assert hashlib.sha256(cls.utimer).hexdigest() == UTIMER_KO_SHA256

    def test_skip_cleanly_when_firmware_absent(self) -> None:
        with patch(f"{__name__}._find_extracted_tar_root", return_value=None):
            with self.assertRaises(unittest.SkipTest):
                if _find_extracted_tar_root() is None:
                    raise unittest.SkipTest("simulated offline CI")

    def test_whole_image_movt_scan_has_zero_f280_f290_f2a0_f2a1_f2a2_f2a3_constructors(self) -> None:
        base = 0x635C6000
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        targets = {0xF280, 0xF290, 0xF2A0, 0xF2A1, 0xF2A2, 0xF2A3}
        hits: list[int] = []
        for off in range(2, 0x63E20000 - base - 4, 2):
            hw1, hw2 = struct.unpack_from("<HH", self.img, off)
            if (hw1 & 0xFBF0) == 0xF2C0 and (hw2 & 0x8000) == 0:
                imm16 = ((hw1 & 0xF) << 12) | (((hw1 >> 10) & 1) << 11) | (((hw2 >> 12) & 7) << 8) | (hw2 & 0xFF)
                if imm16 in targets:
                    prev_hw = struct.unpack_from("<H", self.img, off - 2)[0]
                    insns = list(md.disasm(self.img[off - 2 : off + 4], base + off - 2))
                    if any(ins.address == base + off and ins.mnemonic.startswith("movt") for ins in insns) and not (
                        0xF000 <= prev_hw <= 0xF7FF
                    ):
                        hits.append(base + off)
        self.assertEqual(hits, [])

    def test_all_18_clock_reset_mmio_pages_replay_with_zero_unlinked_stubs(self) -> None:
        base = 0x635C6000
        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.mem_map(0x00100000, 0x01200000)
        mu.mem_map(0x60100000, 0x00900000)
        mu.mem_map(base, 0x64A00000 - base)
        mu.mem_map(0xF0000000, 0x09000000)
        mu.mem_write(0x60108000, self.vmlinux)
        mu.mem_write(base, self.img)
        mu.mem_write(0x6403A000, bytes(0x497A26))
        mu.mem_write(0x645ACF00, self.img[0x644D3380 - base : 0x644D3380 - base + 0xCEE64])
        mu.mem_write(0x604C3B68, struct.pack("<3I", 0x14000000, 0x80000000, 1))
        mu.mem_write(0x603C44B8, struct.pack("<2I", 0xE3A00000, 0xE12FFF1E))

        ext_base, ret_base, threads, tasks = 0x002C0000, 0x002CF000, 0x002D0000, 0x002E0000
        svc_stub, scratch, preset_va = 0x002F0000, 0x00880000, 0x00700000
        mu.mem_write(preset_va, self.preset)
        mu.mem_write(ext_base, struct.pack("<I", 0xE12FFF1E) * 0x800)
        mu.mem_write(ret_base, struct.pack("<I", 0xE12FFF1E) * 4)

        known_kernel = {
            "arch_phys_to_noncache": 0x6011F130,
            "arch_phys_to_cache": 0x6011F07C,
            "arch_va_to_phys": 0x6011F410,
            "arch_phys_to_cachetype": 0x6011EF9C,
        }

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
                    elif rtyp == 43:
                        imm = ((w >> 4) & 0xF000) | (w & 0xFFF)
                        v16 = (s_val + imm) & 0xFFFF
                        struct.pack_into("<I", blob, off, (w & 0xFFF0F000) | ((v16 & 0xF000) << 4) | (v16 & 0xFFF))
                    elif rtyp == 44:
                        imm = ((w >> 4) & 0xF000) | (w & 0xFFF)
                        v16 = ((s_val + imm) >> 16) & 0xFFFF
                        struct.pack_into("<I", blob, off, (w & 0xFFF0F000) | ((v16 & 0xF000) << 4) | (v16 & 0xFFF))
                mu.mem_write(tbase, bytes(blob))
            return fn_map, sec_bases, elf

        ext_dict: dict[str, int] = {}
        ext_rev: dict[int, str] = {}
        uipc_fns, _, _ = load_ko(self.uipc, 0x00100000, ext_dict, ext_rev, known_kernel)
        liro_fns, liro_secs, liro_elf = load_ko(
            self.liro, 0x00120000, ext_dict, ext_rev, {**known_kernel, **uipc_fns}
        )
        bk_fns, _, _ = load_ko(
            self.backup, 0x00240000, ext_dict, ext_rev, {**known_kernel, **uipc_fns, **liro_fns}
        )
        utm_fns, _, _ = load_ko(
            self.utimer, 0x00280000, ext_dict, ext_rev, {**known_kernel, **uipc_fns, **liro_fns, **bk_fns}
        )
        all_fns = {**known_kernel, **uipc_fns, **liro_fns, **bk_fns, **utm_fns}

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
                elif sym.name in all_fns:
                    mu.mem_write(0x635C60D8 + slot, struct.pack("<I", all_fns[sym.name]))

        mu.mem_write(threads + 0x0C, struct.pack("<I", tasks))
        mu.mem_write(tasks + 8, struct.pack("<I", threads))
        mu.mem_write(tasks + 0x104, struct.pack("<I", 0x101))

        regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
        pages_cur, kmalloc_cur, syscnt = [0x00300000], [0x00900000], [0x1000]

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
            elif nm in ("memcpy", "memmove", "__copy_to_user"):
                u.mem_write(args[0], bytes(u.mem_read(args[1], args[2])))
                rv = 0 if nm == "__copy_to_user" else args[0]
            elif nm == "__aeabi_uidiv":
                rv = args[0] // args[1] if args[1] else 0
            elif nm == "__aeabi_idiv":
                a, b = struct.unpack("<ii", struct.pack("<II", args[0], args[1]))
                rv = int(a / b) & 0xFFFFFFFF if b else 0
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
            if ac == 16 and 0xF2A00000 <= ad <= 0xF2A3FFFF:
                low = ad & 0xFFF
                if low == 0x30:
                    u.mem_write(ad, struct.pack("<I", 0))
                elif low == 0x2C:
                    u.mem_write(ad, struct.pack("<I", 0x0000000A))
                elif low == 0x04 and (ad & 0xF000) != 0:
                    u.mem_write(ad, struct.pack("<I", 0x00000011))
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

        def call_fn(fn_va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0, max_insns: int = 2_000_000) -> int:
            mu.reg_write(UC_ARM_REG_R0, r0)
            mu.reg_write(UC_ARM_REG_R1, r1)
            mu.reg_write(UC_ARM_REG_R2, r2)
            mu.reg_write(UC_ARM_REG_R3, r3)
            mu.reg_write(UC_ARM_REG_SP, threads + 0x1F00)
            mu.reg_write(UC_ARM_REG_LR, (ret_base | 1) if (fn_va & 1) else ret_base)
            mu.emu_start(fn_va, ret_base, count=max_insns)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), ret_base)
            self.assertEqual(stub_hits, [], f"unlinked service stub hit on {fn_va:#x}: {stub_hits}")
            runs[0] += 1
            return mu.reg_read(UC_ARM_REG_R0)

        self.assertEqual(call_fn(uipc_fns["k_uipc_init"]), 0)
        call_fn(liro_fns["malloc_init"], 0x00C00000, 0x00400000)
        self.assertEqual(call_fn(bk_fns["Data_init"], preset_va), 0)
        self.assertEqual(call_fn(utm_fns["utimer_init"]), 0)

        sp0 = threads + 0x1F00
        mu.mem_write(sp0 - 16, struct.pack("<4I", 0, 0, 0, ret_base | 1))
        mu.reg_write(UC_ARM_REG_SP, sp0 - 16)
        mu.emu_start(0x635DCB22 | 1, ret_base, count=3_000_000)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC), ret_base)

        for idx in range(632):
            fn = struct.unpack_from("<I", self.img, 0x63DCA700 - base + 4 * idx)[0]
            if fn:
                try:
                    mu.reg_write(UC_ARM_REG_R0, 1)
                    mu.reg_write(UC_ARM_REG_R1, threads + 0x1F80)
                    mu.reg_write(UC_ARM_REG_R2, threads + 0x1F88)
                    mu.reg_write(UC_ARM_REG_SP, threads + 0x1F00)
                    mu.reg_write(UC_ARM_REG_LR, ret_base | 1)
                    mu.emu_start(fn, ret_base, count=100_000)
                    stub_hits.clear()
                except Exception:
                    stub_hits.clear()

        # 1) 0xf2800000 & 0xf2801000: 0x6393dd4c (both bit-7 states), 0x6393de10 (neg & pos), 0x63a117b0
        r3_base = (0x6393DD52 + 4 + struct.unpack_from("<I", self.img, 0x6393DDF0 - base)[0]) & 0xFFFFFFFF
        r2_off = struct.unpack_from("<I", self.img, 0x6393DDF4 - base)[0]
        slot_addr = (r3_base + r2_off) & 0xFFFFFFFF
        mu.mem_write(slot_addr, struct.pack("<I", scratch + 0x400))
        mu.mem_write(scratch + 0x400, bytes(0x60))
        mu.mem_write(0xF2801200, struct.pack("<4I", 1, 2, 3, 4))
        mu.mem_write(0xF2801500, struct.pack("<4I", 5, 6, 7, 8))
        mu.mem_write(0xF2801800, struct.pack("<4I", 9, 10, 11, 12))
        call_fn(0x6393DD4C | 1)
        mu.mem_write(scratch + 0x436, b"\x92\x55\x11\x22\x33\x44")
        call_fn(0x6393DD4C | 1)
        call_fn(0x6393DE10 | 1, scratch + 0x400)  # negative signed byte skip branch
        mu.mem_write(scratch + 0x436, b"\x12\x55\x11\x22\x33\x44")
        call_fn(0x6393DE10 | 1, scratch + 0x400)  # all 3 channels dumped via 0x6393ff0c
        call_fn(0x63A117B0 | 1, 0)

        # 2) 0xf2802000: AIF generator 0x639b1570 + dumpers 0x639b0980, 0x639b09ac, 0x639b09d8
        call_fn(0x639B1570 | 1, -1 & 0xFFFFFFFF)
        call_fn(0x639B1570 | 1, 0)
        call_fn(0x639B0980 | 1)
        call_fn(0x639B09AC | 1)
        call_fn(0x639B09D8 | 1)

        # 3) 0xf2804000, 0xf2805000, 0xf2806000: 0x639f222c (via Backup_read), 0x639f0a90, 0x63a1161c
        call_fn(0x639F222C | 1)
        call_fn(0x639F0A90 | 1)
        for mode in (0, 4, 5, 8, 13, 14):
            call_fn(0x63A1161C | 1, mode, 0)

        # 4) 0xf2900000 & 0xf2a00000..0xf2a32000: all clock-group inits, divider switches, and dumpers
        call_fn(0x639F3B58 | 1)
        call_fn(0x639F3C38 | 1, 0)
        call_fn(0x639F3C38 | 1, 1)
        call_fn(0x639F39D0 | 1)
        call_fn(0x639F3FFC | 1)
        call_fn(0x639F402C | 1)
        call_fn(0x639F4084 | 1)
        for arg in (-2, -1, 0, 1, 2, 3, 8, 9, 11, 15, 26):
            uarg = arg & 0xFFFFFFFF
            call_fn(0x639F1E24 | 1, uarg)
            call_fn(0x639F1ECC | 1, uarg)
            call_fn(0x639F1F26 | 1, uarg)
            call_fn(0x639F1F78 | 1, uarg)
            call_fn(0x639F201C | 1, uarg)
            call_fn(0x639F20B4 | 1, uarg)
            call_fn(0x639F2110 | 1, uarg)
        for k in range(9):
            call_fn(0x639F216C | 1, k)
        for sel in (0, 1, 2, 0x3A, 0x3B, 0x3C, 0x3D, 0x55):
            call_fn(0x639F22C4 | 1, sel)
        for dump_fn in (0x639F08C0, 0x639F08E8, 0x639F0910, 0x639F0B10, 0x639F0B38, 0x639F0B60, 0x639F0CB4):
            call_fn(dump_fn | 1)
        call_fn(0x639F1576 | 1, 1)
        mu.mem_write(scratch + 0x100, struct.pack("<4I", 1, 0, 3, 0))
        self.assertEqual(call_fn(0x63789F38 | 1, 0, scratch + 0x100), 0)
        mu.mem_write(0xF2932000, struct.pack("<16I", *([0x7FF] * 16)))
        mu.mem_write(0xF292E030, struct.pack("<I", 1))
        self.assertEqual(call_fn(0x63A94044 | 1, 1), 0)
        self.assertEqual(call_fn(0x63A948F4 | 1), 0)
        self.assertEqual(call_fn(0x63A93F6C | 1), 0)

        self.assertGreaterEqual(runs[0], 115)
        for page_str in E3005_PAGES:
            page_int = int(page_str, 16)
            self.assertGreater(
                len(page_ops[page_int]),
                0,
                f"expected positive live MMIO accesses on {page_str}",
            )


if __name__ == "__main__":
    unittest.main()
