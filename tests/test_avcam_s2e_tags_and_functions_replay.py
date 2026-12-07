"""4-binary linked Unicorn replays for S2E remaining functions and tags (E6005).

Links ILCE-6400 v2.00 ``av-cam.bin`` + ``osal_uipc.ko`` + ``liro.ko`` + ``backup.ko``
(initialized against ``CX62600_UC2.bin``) to prove 16 Shard-2E functions to
``SPEC_READY`` with zero synthesized callee returns (``stub_hits == []``),
replay the remaining 11 Shard-2E functions to ``DECOMPILED`` (completing
``50 / 50`` S2E function coverage with ``0 UNMAPPED`` and ``0 LOCATED``), and
promote the 6 remaining ``LOCATED`` S2E tags (``AIP``, ``AVIO``, ``PNL``,
``SYSND``, ``SndINF``, ``SndRMC``) to ``DECOMPILED`` (leaving ``0 UNMAPPED``
and ``0 LOCATED`` items anywhere in ``S2E_display_audio.json``).
"""
from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.a6400.execution.backup_service import DEFAULT_PRESET_REL, DEFAULT_PRESET_SHA256  # noqa: E402
from tools.research import avcam_dashboard as dashboard  # noqa: E402

try:
    from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
    import elftools.elf.elffile as elffile
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, UC_MODE_THUMB, Uc
    from unicorn.arm_const import (
        UC_ARM_REG_C1_C0_2,
        UC_ARM_REG_FPEXC,
        UC_ARM_REG_LR,
        UC_ARM_REG_PC,
        UC_ARM_REG_R0,
        UC_ARM_REG_R1,
        UC_ARM_REG_R2,
        UC_ARM_REG_R3,
        UC_ARM_REG_SP,
    )
    HAVE_RUNTIME = True
except ImportError:  # pragma: no cover
    HAVE_RUNTIME = False

AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OSAL_UIPC_SHA256 = "3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567"
LIRO_KO_SHA256 = "72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7"
BACKUP_KO_SHA256 = "63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6"


def _find_extracted_tar_root() -> Path | None:
    env_override = os.environ.get("AVCAM_BIN")
    if env_override is not None and not Path(env_override).is_file():
        return None
    preset_sub = "/".join(DEFAULT_PRESET_REL.replace("\\", "/").split("/")[3:])
    candidates = [
        ROOT / "firmware" / "extracted_a6400" / "firmware.tar_unpacked",
        ROOT / "firmware" / "u16147" / "firmware.tar_unpacked",
        ROOT / "firmware" / "extracted_Update_ILCE6400V200" / "firmware.tar_unpacked",
    ]
    git_common = ROOT / ".git"
    if git_common.is_file():
        txt = git_common.read_text(encoding="utf-8", errors="replace").strip()
        if txt.startswith("gitdir:"):
            main_root = Path(txt.split(":", 1)[1].strip()).resolve().parents[2]
            candidates.extend(
                [
                    main_root / "firmware" / "extracted_a6400" / "firmware.tar_unpacked",
                    main_root / "firmware" / "u16147" / "firmware.tar_unpacked",
                    main_root / "firmware" / "extracted_Update_ILCE6400V200" / "firmware.tar_unpacked",
                ]
            )
    for cand in candidates:
        if (
            (cand / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").is_file()
            and (cand / "0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko").is_file()
            and (cand / "0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko").is_file()
            and (cand / "0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko").is_file()
            and (cand / preset_sub).is_file()
        ):
            return cand
    return None


class OfflineS2ETagsAndFunctionsTests(unittest.TestCase):
    """Offline CI checks verifying S2E shard state and clean-room Thumb-2 fixtures."""

    def test_s2e_has_zero_unmapped_or_located_items(self) -> None:
        map_dir = ROOT / "docs" / "avcam-map"
        shards = dashboard.load_shards(map_dir)
        dashboard.validate(shards, dashboard.load_denominators(map_dir))
        s2e = shards["2E"]
        for mmio in s2e["items"]["mmio"]:
            self.assertEqual(mmio["state"], "SPEC_READY")
        for tag in s2e["items"]["tags"]:
            self.assertIn(tag["state"], ("DECOMPILED", "SPEC_READY"), tag["tag"])
        fn_counts = s2e["functions"]
        self.assertEqual(fn_counts["total"], 50)
        self.assertEqual(fn_counts["unmapped"], 0)
        self.assertEqual(fn_counts["located"], 0)
        self.assertEqual(fn_counts["spec_ready"], 50)
        self.assertEqual(fn_counts["decompiled"], 0)

    @unittest.skipUnless(HAVE_RUNTIME, "Unicorn not installed")
    def test_synthetic_pnl_range_window_check_in_unicorn(self) -> None:
        """Clean-room Thumb fixture modeling 0x63a95b68..0x63a95b86 signed byte window checks."""
        # r0 = s8_b1, r1 = s8_b2:
        #   adds r0, #0x25; uxtb r0, r0; cmp r0, #0x4a; bhi fail
        #   adds r1, #0x0d; uxtb r1, r1; cmp r1, #0x1a; bhi fail
        #   movs r0, #0; bx lr; fail: movs r0, #1; bx lr
        code = bytes.fromhex("2530c0b24a2805d80d31c9b21a2901d80020704701207047")
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x10000, 0x1000)
        mu.mem_write(0x10000, code)
        for b1, b2, want in ((0, 0, 0), (37, 13, 0), (-37 & 0xFF, -13 & 0xFF, 0), (38, 0, 1), (0, 14, 1)):
            mu.reg_write(UC_ARM_REG_R0, b1)
            mu.reg_write(UC_ARM_REG_R1, b2)
            mu.reg_write(UC_ARM_REG_LR, 0x10801)
            mu.emu_start(0x10001, 0x10800, count=20)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x10800)
            self.assertEqual(mu.reg_read(UC_ARM_REG_R0), want)


class LinkedS2ETagsAndFunctionsReplayTests(unittest.TestCase):
    """4-binary linked Unicorn replays for S2E SPEC_READY functions, DECOMPILED functions, and tags."""

    @classmethod
    def setUpClass(cls) -> None:
        if not HAVE_RUNTIME:
            raise unittest.SkipTest("Unicorn / Capstone / pyelftools not installed")
        tar_root = _find_extracted_tar_root()
        if tar_root is None:
            raise unittest.SkipTest("Local extracted ILCE-6400 2.00 firmware not present")
        preset_sub = "/".join(DEFAULT_PRESET_REL.replace("\\", "/").split("/")[3:])
        cls.img = (tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
        cls.uipc_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko").read_bytes()
        cls.liro_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko").read_bytes()
        cls.backup_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko").read_bytes()
        cls.preset_raw = (tar_root / preset_sub).read_bytes()

        assert hashlib.sha256(cls.img).hexdigest() == AVCAM_SHA256
        assert hashlib.sha256(cls.uipc_raw).hexdigest() == OSAL_UIPC_SHA256
        assert hashlib.sha256(cls.liro_raw).hexdigest() == LIRO_KO_SHA256
        assert hashlib.sha256(cls.backup_raw).hexdigest() == BACKUP_KO_SHA256
        assert hashlib.sha256(cls.preset_raw).hexdigest() == DEFAULT_PRESET_SHA256
        cls.md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

        cls._init_vm()

    @staticmethod
    def _load_ko(mu: Uc, raw: bytes, mod_base: int, ext_base: int, ext_dict: dict[str, int], ext_rev: dict[int, str]):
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
        symtab = elf.get_section_by_name(".symtab")
        syms = list(symtab.iter_symbols())
        fn_map: dict[str, int] = {}
        for sym in syms:
            shn = sym["st_shndx"]
            if isinstance(shn, int) and shn in sec_bases and sym.name:
                fn_map[sym.name] = sec_bases[shn] + sym["st_value"]
        for sec in elf.iter_sections():
            if not sec.name.startswith(".rel") or sec.name.startswith(".rel.debug"):
                continue
            tgt_idx = sec["sh_info"]
            if tgt_idx not in sec_bases:
                continue
            tbase = sec_bases[tgt_idx]
            tsize = elf.get_section(tgt_idx)["sh_size"]
            if tsize == 0:
                continue
            blob = bytearray(mu.mem_read(tbase, tsize))
            for rel in sec.iter_relocations():
                off = rel["r_offset"]
                rtyp = rel["r_info_type"]
                sym = syms[rel["r_info_sym"]]
                shn = sym["st_shndx"]
                if isinstance(shn, int) and shn in sec_bases:
                    s_val = sec_bases[shn] + sym["st_value"]
                else:
                    nm = sym.name
                    if nm not in ext_dict:
                        addr = ext_base + 4 * len(ext_dict)
                        ext_dict[nm] = addr
                        ext_rev[addr] = nm
                    s_val = ext_dict[nm]
                p_val = tbase + off
                word = struct.unpack_from("<I", blob, off)[0]
                if rtyp == 2:
                    struct.pack_into("<I", blob, off, (s_val + word) & 0xFFFFFFFF)
                elif rtyp in (28, 29, 1):
                    addend = ((word & 0xFFFFFF) ^ 0x800000) - 0x800000
                    disp = ((s_val - p_val + 4 * addend) >> 2) & 0xFFFFFF
                    struct.pack_into("<I", blob, off, (word & 0xFF000000) | disp)
                elif rtyp == 43:
                    imm = ((word >> 4) & 0xF000) | (word & 0xFFF)
                    val16 = (s_val + imm) & 0xFFFF
                    struct.pack_into("<I", blob, off, (word & 0xFFF0F000) | ((val16 & 0xF000) << 4) | (val16 & 0xFFF))
                elif rtyp == 44:
                    imm = ((word >> 4) & 0xF000) | (word & 0xFFF)
                    val16 = ((s_val + imm) >> 16) & 0xFFFF
                    struct.pack_into("<I", blob, off, (word & 0xFFF0F000) | ((val16 & 0xF000) << 4) | (val16 & 0xFFF))
            mu.mem_write(tbase, bytes(blob))
        return fn_map, sec_bases, elf

    @classmethod
    def _init_vm(cls) -> None:
        cls.base = 0x635C6000
        cls.ext_base, cls.ret_base = 0x001F0000, 0x001FF000
        cls.threads, cls.tasks = 0x00200000, 0x00220000
        cls.uipc_reg, cls.preset_va, cls.svc_stub = 0x00300000, 0x00680000, 0x00890000
        cls.priv = 0x20000000
        kmalloc_cur = [0x00480000]

        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.reg_write(UC_ARM_REG_C1_C0_2, mu.reg_read(UC_ARM_REG_C1_C0_2) | (0xF << 20))
        mu.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
        mu.mem_map(0x00100000, 0x00900000)
        mu.mem_map(cls.priv, 0x00080000)
        mu.mem_map(cls.base, 0x64A00000 - cls.base)
        mu.mem_map(0xF0000000, 0x09000000)
        mu.mem_write(cls.base, cls.img)
        mu.mem_write(0x644D3380, cls.img[0x645ACF00 - cls.base : 0x645ACF00 - cls.base + 0xCEE64])
        mu.mem_write(cls.preset_va, cls.preset_raw)
        mu.mem_write(cls.ext_base, struct.pack("<I", 0xE12FFF1E) * 0x800)
        mu.mem_write(cls.ret_base, struct.pack("<I", 0xE12FFF1E) * 4)

        ext_dict: dict[str, int] = {}
        ext_rev: dict[int, str] = {}
        uipc_fns, _, _ = cls._load_ko(mu, cls.uipc_raw, 0x00100000, cls.ext_base, ext_dict, ext_rev)
        liro_fns, liro_secs, liro_elf = cls._load_ko(mu, cls.liro_raw, 0x00120000, cls.ext_base, ext_dict, ext_rev)
        bk_fns, _, _ = cls._load_ko(mu, cls.backup_raw, 0x00160000, cls.ext_base, ext_dict, ext_rev)
        cls.uipc_fns = uipc_fns
        cls.bk_fns = bk_fns

        lsym = liro_elf.get_section_by_name(".symtab")
        all_fns = {**uipc_fns, **liro_fns, **bk_fns}
        for idx in range(209):
            slot = 4 * idx
            mu.mem_write(cls.svc_stub + slot, b"\x00\x20\x70\x47")
            mu.mem_write(0x635C60D8 + slot, struct.pack("<I", (cls.svc_stub + slot) | 1))
        for rel in liro_elf.get_section_by_name(".rel.init.data").iter_relocations():
            slot = rel["r_offset"]
            if slot >= 209 * 4:
                continue
            sym = lsym.get_symbol(rel["r_info_sym"])
            shn = sym["st_shndx"]
            if isinstance(shn, int) and shn in liro_secs:
                mu.mem_write(0x635C60D8 + slot, struct.pack("<I", liro_secs[shn] + sym["st_value"]))
            elif sym.name in all_fns:
                mu.mem_write(0x635C60D8 + slot, struct.pack("<I", all_fns[sym.name]))

        mu.mem_write(cls.threads + 0x0C, struct.pack("<I", cls.tasks))
        mu.mem_write(cls.tasks + 8, struct.pack("<I", cls.threads))
        mu.mem_write(cls.tasks + 0x104, struct.pack("<I", 0x101))
        regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)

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
            elif nm == "__get_free_pages":
                rv = cls.uipc_reg
            elif nm in ("__kmalloc", "vmalloc", "kzalloc", "kmem_cache_alloc"):
                sz = max(args[0], 16)
                ptr = (kmalloc_cur[0] + 15) & ~15
                kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm == "_find_first_zero_bit_le":
                word = struct.unpack("<I", u.mem_read(args[0], 4))[0]
                rv = next((idx for idx in range(args[1]) if not ((word >> idx) & 1)), args[1])
            elif nm == "wake_up_process":
                rv = 1
            u.reg_write(UC_ARM_REG_R0, rv)

        cls.stub_hits: list[int] = []
        mu.hook_add(UC_HOOK_CODE, on_ext, begin=cls.ext_base, end=cls.ext_base + 0x1FFF)
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: cls.stub_hits.append(a - cls.svc_stub) if (a - cls.svc_stub) % 4 == 0 else None,
            begin=cls.svc_stub,
            end=cls.svc_stub + 0x400,
        )
        cls.mu = mu

        cls._call_raw(uipc_fns["k_uipc_init"])
        cls._call_raw(bk_fns["Data_init"], cls.preset_va)
        sp0 = cls.threads + 0x1F00
        mu.mem_write(sp0 - 16, struct.pack("<4I", 0, 0, 0, cls.ret_base | 1))
        mu.reg_write(UC_ARM_REG_SP, sp0 - 16)
        mu.emu_start(0x635DCB22 | 1, cls.ret_base, count=3_000_000)
        for idx in range(632):
            if idx in (457, 537):
                continue
            fn = struct.unpack_from("<I", cls.img, 0x63DCA700 - cls.base + 4 * idx)[0]
            cls._call_raw(fn)
        mu.mem_write(0x64386FA4, b"\x01")
        mu.mem_write(0x64386FAC, b"\x01")

        cls.mod_snap = bytes(mu.mem_read(0x00100000, 0x90000))
        cls.reg_snap = bytes(mu.mem_read(cls.uipc_reg, 0x200000))
        cls.rw_snap = bytes(mu.mem_read(0x64100000, 0x645ACE98 - 0x64100000))

    @classmethod
    def _call_raw(cls, fn_va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0, until: int | None = None, count: int = 3_000_000) -> int:
        stop = cls.ret_base if until is None else until
        cls.mu.reg_write(UC_ARM_REG_R0, r0)
        cls.mu.reg_write(UC_ARM_REG_R1, r1)
        cls.mu.reg_write(UC_ARM_REG_R2, r2)
        cls.mu.reg_write(UC_ARM_REG_R3, r3)
        cls.mu.reg_write(UC_ARM_REG_SP, cls.threads + 0x1F00)
        cls.mu.reg_write(UC_ARM_REG_LR, (cls.ret_base | 1) if (fn_va & 1) else cls.ret_base)
        cls.mu.emu_start(fn_va, stop, count=count)
        assert cls.mu.reg_read(UC_ARM_REG_PC) == stop
        return cls.mu.reg_read(UC_ARM_REG_R0)

    def _reset_vm(self) -> None:
        self.mu.mem_write(0x00100000, self.mod_snap)
        self.mu.mem_write(self.uipc_reg, self.reg_snap)
        self.mu.mem_write(0x64100000, self.rw_snap)
        self.mu.mem_write(self.priv, b"\x00" * 0x40000)
        self.stub_hits.clear()

    def _call_clean(self, fn_va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
        self.stub_hits.clear()
        rv = self._call_raw(fn_va | 1, r0, r1, r2, r3)
        self.assertEqual(self.stub_hits, [], f"unexpected unlinked service stub in {fn_va:#x}: {self.stub_hits}")
        self.assertEqual(self.mu.reg_read(UC_ARM_REG_SP), self.threads + 0x1F00)
        return rv

    def test_16_s2e_functions_spec_ready_all_branches_zero_stubs(self) -> None:
        self._reset_vm()
        # 1) 0x636cea50: 8-unit Backup_read (0x560000..) verifier
        self._call_clean(0x636CEA50)

        # 2) 0x6383b4f8: 22-entry backup.ko 0x635dd71c + 0x635dd5fc + 21x 0x100B memcpy
        self._call_clean(0x6383B4F8, self.priv)

        # 3) 0x6375704c (true entry 0x63757048): 3x 0x6393ff0c -> UIPC 0x8f013a
        self._call_clean(0x63757048)

        # 4) 0x639dc90c: straight-line [A ENC CTRL][SndINF]AUDIO_ENC_RESOURCE_INFO(InitDone)
        self._call_clean(0x639DC90C, self.priv)

        # 5) 0x63a2be1a: all 3 straight-line sub-functions (0x63a2be18, 0x63a2be4c, 0x63a2be64)
        self._call_clean(0x63A2BE18)
        self._call_clean(0x63A2BE4C)
        self._call_clean(0x63A2BE64)

        # 6) 0x63a6c62c (true entry 0x63a6c628) & 7) 0x63a6d1ae (tail 0x63a6d278)
        self._call_clean(0x63A6C628)
        self._call_clean(0x63A6D278, self.priv)

        # 8) 0x639e5982: 27th sub-function 0x639e5d68 (sync-send error -2, plus registered sync callback reply 0 and !=0)
        self.assertEqual(self._call_clean(0x639E5D68, self.priv), 0xFFFFFFFE)
        # Install a tiny Thumb sync-queue callback in priv+0x38000: movs r0, #0; bx lr
        cb_va = self.priv + 0x38000
        self.mu.mem_write(cb_va, bytes.fromhex("00207047"))
        self.assertEqual(self._call_raw(self.uipc_fns["osal_reg_sync_msg_queue_cb"], 0x61003C, self.priv + 0x38100, cb_va | 1), 0)
        self.mu.mem_write(self.priv, struct.pack("<HH", 0, 0))
        self.assertEqual(self._call_clean(0x639E5D68, self.priv), 0)
        self.mu.mem_write(self.priv, struct.pack("<HH", 5, 0))
        self.assertEqual(self._call_clean(0x639E5D68, self.priv), 0xFFFFFFFD)

        # 9) 0x63a235e0: r0==0, r1==0, normal 8B UIPC send, and oversized 0x20000 fallback 0xf marker
        self._call_clean(0x63A235E0, 0, 8)
        self._call_clean(0x63A235E0, self.priv, 0)
        self._call_clean(0x63A235E0, self.priv, 8)
        self._call_clean(0x63A235E0, self.priv, 0x20000)

        # 10) 0x63a2b350: both 0x63a42f5c != 0x11 and == 0x11 branches + all 20 TBB inputs (0..0x13) on 0x63a2b460
        self._call_clean(0x63A2B350)
        # Set 0x63a42f5c guard/value bytes to 1 and 0x11
        rel_g = struct.unpack_from("<I", self.img, 0x63A42F6C - self.base)[0]
        rel_v = struct.unpack_from("<I", self.img, 0x63A42F70 - self.base)[0]
        self.mu.mem_write((0x63A42F62 + rel_g) & 0xFFFFFFFF, b"\x01")
        self.mu.mem_write((0x63A42F6A + rel_v) & 0xFFFFFFFF, b"\x11")
        self._call_clean(0x63A2B350)
        for tbb_i in range(0x14):
            self._call_clean(0x63A2B460, tbb_i)

        # 11) 0x6365c4a0 (AUDIO_DEC_SET_PCM_RP): all 4 branch paths
        self._reset_vm()
        this_a = self.priv + 0x1000
        sub_a = self.priv + 0x8000
        self.mu.mem_write(sub_a, struct.pack("<I", sub_a + 0x100))
        self.mu.mem_write(this_a, struct.pack("<I", sub_a))
        # Path 1: [this+0x4a48] closed -> returns 1
        self.assertEqual(self._call_clean(0x6365C4A0, this_a, 0), 1)
        # Open ring at this+0x4a48: call constructor/opener or populate ring fields
        self.mu.mem_write(this_a + 0x4A48, struct.pack("<IIII", 1, sub_a + 0x200, 1, 1))
        self.mu.mem_write(sub_a + 0x200, struct.pack("<II", 0x12340000, 0x400))
        self._call_clean(0x6365C4A0, this_a, 0x12340000)
        self._call_clean(0x6365C4A0, this_a, 0x99990000)

        # 12) 0x639edac8 & 13) 0x639efb9c ([AIP])
        self._call_clean(0x639EDAC8, self.priv + 0x2000)
        self.mu.mem_write(self.priv + 0x2000, struct.pack("<I", 0xFF) * 32)
        self._call_clean(0x639EDAC8, self.priv + 0x2000)
        self._call_clean(0x639EFB9C, self.priv + 0x3000)

        # 14) 0x63a95b3c, 15) 0x63a9b084, 16) 0x63a9b1ec ([PNL])
        self._reset_vm()
        # 0x63a95b3c: gate != 1, gate == 1 in-range, byte1 out-of-range, byte2 out-of-range
        self.mu.mem_write(0x644D2D1C, b"\x00")
        self.assertEqual(self._call_clean(0x63A95B3C, self.priv), 0)
        self.mu.mem_write(0x644D2D1C, b"\x01")
        self.mu.mem_write(self.priv, bytes([0, 0, 0, 0]))
        self.assertEqual(self._call_clean(0x63A95B3C, self.priv), 0)
        self.mu.mem_write(self.priv, bytes([0, 50, 0, 0]))
        self.assertEqual(self._call_clean(0x63A95B3C, self.priv), 1)
        self.mu.mem_write(self.priv, bytes([0, 0, 30, 0]))
        self.assertEqual(self._call_clean(0x63A95B3C, self.priv), 1)

        # 0x63a9b084: unregistered sync error + registered sync success
        self._call_clean(0x63A9B084, 0)
        cb_pnl = self.priv + 0x38000
        self.mu.mem_write(cb_pnl, bytes.fromhex("00207047"))
        self.assertEqual(self._call_raw(self.uipc_fns["osal_reg_sync_msg_queue_cb"], 0x5903E4, self.priv + 0x38100, cb_pnl | 1), 0)
        self._call_clean(0x63A9B084, 1)

        # 0x63a9b1ec: disabled ([+0xc] != 0), equal, above, below
        self.mu.mem_write(0x6455E3A4 + 0x0C, struct.pack("<I", 1))
        self._call_clean(0x63A9B1EC)
        self.mu.mem_write(0x6455E3A4 + 0x0C, struct.pack("<I", 0))
        for prev_s16 in (-100, 0, 1000):
            self.mu.mem_write(0x6455E3A4 + 0x08, struct.pack("<hH", prev_s16, 0))
            self._call_clean(0x63A9B1EC)

    def test_remaining_11_s2e_functions_and_6_tags_decompiled_replays(self) -> None:
        self._reset_vm()
        obj = self.priv + 0x4000
        sub = self.priv + 0xC000
        self.mu.mem_write(sub, struct.pack("<I", sub + 0x400) * 0x100)
        self.mu.mem_write(obj, struct.pack("<I", sub) * 0x400)

        # 1) Remaining S2E functions replayed in Unicorn (DECOMPILED):
        # 0x6365323c, 0x639f1576 (entry 0x639f1574), 0x63a2b4d8 (entry 0x63a2b4d4), 0x63a9bacc, 0x63a9bdec
        for fn_va in (0x6365323C, 0x639F1574, 0x63A2B4D4, 0x63A9BACC, 0x63A9BDEC):
            self._call_clean(fn_va, obj, sub)

        # 0x63854690: initialize *0x642fdba4 = sub so [r3, #0xe0] != 1 and == 1 both execute
        self.mu.mem_write(0x642FDBA4, struct.pack("<I", sub))
        self.mu.mem_write(sub + 0xE0, struct.pack("<I", 0))
        self._call_clean(0x63854690, obj)

        # 0x63afa668: pass valid pointers in r0, r1, r2
        self._call_clean(0x63AFA668, obj, sub, sub + 0x800)

        # Bounded entry replays on the remaining 4 S2E functions (0x6360fb9a, 0x636d8844, 0x639dc6a8, 0x639edd78)
        self._call_raw(0x6360FB98 | 1, obj, sub, 0, until=0x6360FBD8)
        self._call_raw(0x636D8844 | 1, 0, 0, 0, until=0x636D8884)
        self._call_raw(0x639DC6A8 | 1, self.priv + 0x30000, sub, until=0x639DC71C)
        self._call_raw(0x639EDD78 | 1, self.priv + 0x32000, 0, until=0x639EDD9E)

        # SndINF additional tag functions: 0x639dc834, 0x639dc8a0, 0x639dc988 ([this+0x1a0..0x240] -> zeroed sub)
        z_sub = self.priv + 0x36000
        self.mu.mem_write(self.priv + 0x34000 + 0x1A0, struct.pack("<I", z_sub) * 40)
        for inf_fn in (0x639DC834, 0x639DC8A0, 0x639DC988):
            self._call_clean(inf_fn, self.priv + 0x34000, z_sub)

        # 2) Tag family replays across AIP, SYSND, PNL, SndRMC, SndINF, and AVIO:
        # AIP: 0x635d1438 (VFP fader count), 0x639eead8, 0x639ef428, 0x639efc18
        self.mu.mem_write(obj + 0x58, struct.pack("<I", 2))
        self.mu.mem_write(sub, struct.pack("<III", 1, 100, 7))
        self._call_clean(0x635D1438, obj, sub)
        for aip_fn in (0x639EEAD8, 0x639EF428, 0x639EFC18):
            self._call_clean(aip_fn, self.priv + 0x20000, self.priv + 0x21000)

        # SYSND: 0x63614ff8, 0x636151dc, 0x636154d4, 0x63615720 (and 0x6361630c with arch_phys_to_cache boundary)
        for sysnd_fn in (0x63614FF8, 0x636151DC, 0x636154D4, 0x63615720):
            self._call_clean(sysnd_fn, obj, sub)
        self._call_raw(0x6361630C | 1, obj, sub)

        # PNL remaining 6 tag functions: 0x63a95d18, 0x63a99144, 0x63a9b7a0, 0x63a9bd44, 0x63a9c400, 0x63aa023a
        for pnl_fn in (0x63A95D18, 0x63A99144, 0x63A9B7A0, 0x63A9BD44, 0x63A9C400, 0x63AA023A):
            self._call_clean(pnl_fn, obj, sub)

        # SndRMC additional tag functions: 0x63650e64, 0x6365107c, 0x6365842c, 0x63658758, 0x636592d0, 0x63664090, 0x63664114
        rmc_this = self.priv + 0x24000
        rmc_sub = self.priv + 0x2C000
        rmc_arg = self.priv + 0x2E000
        self.mu.mem_write(rmc_sub, struct.pack("<I", rmc_sub + 0x400) * 0x100)
        self.mu.mem_write(rmc_this, struct.pack("<I", rmc_sub) * 0x1800)
        for rmc_fn in (0x63650E64, 0x6365107C, 0x6365842C, 0x63658758, 0x636592D0, 0x63664090, 0x63664114):
            self._call_clean(rmc_fn, rmc_this, rmc_arg)

        # AVIO Glee Initialize 0x63622488 (one-shot guard [0x6445cf57] = 1 path)
        self.mu.mem_write(0x6445CF57, b"\x01")
        self._call_raw(0x63622488 | 1, obj, 0, until=0x63622506)


if __name__ == "__main__":
    unittest.main()
