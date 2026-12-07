"""5-binary linked Unicorn closure for S2E tags and functions (E6007).

Links ILCE-6400 v2.00 ``av-cam.bin`` + ``vmlinux.bin`` + ``osal_uipc.ko`` +
``liro.ko`` + ``backup.ko`` (initialized against ``CX62600_UC2.bin``,
``kemco.txt`` ``memrsv=`` regions, and ``TPIDRURO`` TCB pointer) to promote:
- 4 Shard-2E tags ``DECOMPILED -> SPEC_READY``: ``AIP`` (all 9 functions /
  10 strings), ``PNL`` (all 11 functions / 37 strings across inactive,
  ``cb == NULL``, and ``cb != NULL`` paths), ``SYSND`` (all 5 functions /
  11 referenced strings), and ``SndRMC`` (all 16 functions / 16 strings),
  all with ``stub_hits == []``.
- 8 Shard-2E functions ``DECOMPILED -> SPEC_READY`` (``39 -> 47 / 50 = 94%``):
  ``0x6365323c``, ``0x63854690``, ``0x639edd78``, ``0x639f1576`` (entry
  ``0x639f1574``), ``0x63a2b4d8`` (entry ``0x63a2b4d4``), ``0x63a9bacc``,
  ``0x63a9bdec``, and ``0x63afa668``.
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
    import elftools.elf.elffile as elffile
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, UC_MODE_THUMB, Uc
    from unicorn.arm_const import (
        UC_ARM_REG_C1_C0_2,
        UC_ARM_REG_C13_C0_3,
        UC_ARM_REG_FPEXC,
        UC_ARM_REG_LR,
        UC_ARM_REG_PC,
        UC_ARM_REG_R0,
        UC_ARM_REG_R1,
        UC_ARM_REG_R2,
        UC_ARM_REG_R3,
        UC_ARM_REG_R4,
        UC_ARM_REG_SP,
    )
    HAVE_RUNTIME = True
except ImportError:  # pragma: no cover
    HAVE_RUNTIME = False

AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
VMLINUX_SHA256 = "12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707"
KEMCO_SHA256 = "5f9573148e6dc71d9ddf8f64de1311e6241a411eaba110288ae83f5cc02d50ca"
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
            and (cand / "0700_part_image/dev/nflasha3_unpacked/vmlinux.bin").is_file()
            and (cand / "0800_appli/setting/kemco.txt").is_file()
            and (cand / "0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko").is_file()
            and (cand / "0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko").is_file()
            and (cand / "0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko").is_file()
            and (cand / preset_sub).is_file()
        ):
            return cand
    return None


class OfflineS2E5BinaryClosureTests(unittest.TestCase):
    """Tracked-shard and clean-room synthetic checks that run in CI without firmware."""

    def test_s2e_updated_tag_and_function_maturity(self) -> None:
        map_dir = ROOT / "docs" / "avcam-map"
        shards = dashboard.load_shards(map_dir)
        dashboard.validate(shards, dashboard.load_denominators(map_dir))
        s2e = shards["2E"]
        tags = {t["tag"]: t["state"] for t in s2e["items"]["tags"]}
        for spec_tag in ("AIP", "AVIO", "EVF", "PNL", "PNLEVF", "SYSND", "SYSV", "SndINF", "SndRMC", "Sysv"):
            self.assertEqual(tags[spec_tag], "SPEC_READY", spec_tag)
        fn_counts = s2e["functions"]
        self.assertEqual(fn_counts["total"], 50)
        self.assertEqual(fn_counts["unmapped"], 0)
        self.assertEqual(fn_counts["located"], 0)
        self.assertEqual(fn_counts["spec_ready"], 50)
        self.assertEqual(fn_counts["decompiled"], 0)

    @unittest.skipUnless(HAVE_RUNTIME, "Unicorn not installed")
    def test_synthetic_aip_seq_wrap_counter_in_unicorn(self) -> None:
        """Clean-room Thumb fixture modeling 0x639ed8b0..0x639ed8c8 1..255 sequence wrap."""
        # r0 = counter_ptr:
        #   ldrb r1, [r0]; cmp r1, #0xff; bne inc; movs r1, #1; b store; inc: adds r1, #1; store: strb r1, [r0]; mov r0, r1; bx lr
        code = bytes.fromhex("0178ff2901d1012100e00131017008467047")
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x10000, 0x2000)
        mu.mem_write(0x10000, code)
        for cur, want in ((0, 1), (41, 42), (254, 255), (255, 1)):
            mu.mem_write(0x11000, bytes([cur]))
            mu.reg_write(UC_ARM_REG_R0, 0x11000)
            mu.reg_write(UC_ARM_REG_LR, 0x10801)
            mu.emu_start(0x10001, 0x10800, count=20)
            self.assertEqual(mu.reg_read(UC_ARM_REG_R0), want)
            self.assertEqual(mu.mem_read(0x11000, 1)[0], want)


class LinkedS2E5BinaryClosureReplayTests(unittest.TestCase):
    """5-binary linked Unicorn replays proving 4 S2E tags and 8 S2E functions to SPEC_READY."""

    @classmethod
    def setUpClass(cls) -> None:
        if not HAVE_RUNTIME:
            raise unittest.SkipTest("Unicorn / pyelftools not installed")
        tar_root = _find_extracted_tar_root()
        if tar_root is None:
            raise unittest.SkipTest("Local extracted ILCE-6400 2.00 firmware not present")
        preset_sub = "/".join(DEFAULT_PRESET_REL.replace("\\", "/").split("/")[3:])
        cls.img = (tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
        cls.ker = (tar_root / "0700_part_image/dev/nflasha3_unpacked/vmlinux.bin").read_bytes()
        cls.kemco = (tar_root / "0800_appli/setting/kemco.txt").read_bytes()
        cls.uipc_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko").read_bytes()
        cls.liro_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko").read_bytes()
        cls.backup_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko").read_bytes()
        cls.preset_raw = (tar_root / preset_sub).read_bytes()

        assert hashlib.sha256(cls.img).hexdigest() == AVCAM_SHA256
        assert hashlib.sha256(cls.ker).hexdigest() == VMLINUX_SHA256
        assert hashlib.sha256(cls.kemco).hexdigest() == KEMCO_SHA256
        assert hashlib.sha256(cls.uipc_raw).hexdigest() == OSAL_UIPC_SHA256
        assert hashlib.sha256(cls.liro_raw).hexdigest() == LIRO_KO_SHA256
        assert hashlib.sha256(cls.backup_raw).hexdigest() == BACKUP_KO_SHA256
        assert hashlib.sha256(cls.preset_raw).hexdigest() == DEFAULT_PRESET_SHA256

        cls._init_vm()

    @staticmethod
    def _load_ko(
        mu: Uc,
        raw: bytes,
        mod_base: int,
        ext_base: int,
        ext_dict: dict[str, int],
        ext_rev: dict[int, str],
        known_syms: dict[str, int] | None = None,
    ):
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
                elif known_syms and sym.name in known_syms:
                    s_val = known_syms[sym.name]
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
        cls.priv, cls.big_buf = 0x20000000, 0x71000000
        cls.tcb_va = cls.priv + 0x78000
        cls.kmalloc_cur = [0x00480000]

        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.reg_write(UC_ARM_REG_C1_C0_2, mu.reg_read(UC_ARM_REG_C1_C0_2) | (0xF << 20))
        mu.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
        mu.mem_map(0x00100000, 0x00900000)
        mu.mem_map(cls.priv, 0x00080000)
        mu.mem_map(0x60000000, 0x00600000)
        mu.mem_map(cls.base, 0x64A00000 - cls.base)
        mu.mem_map(cls.big_buf, 0x00100000)
        mu.mem_map(0x74000000, 0x00200000)
        mu.mem_map(0xF0000000, 0x0A000000)
        mu.mem_map(0xFFFF0000, 0x00010000)

        mu.mem_write(0x60108000, cls.ker)
        mu.mem_write(cls.base, cls.img)
        mu.mem_write(0x644D3380, cls.img[0x645ACF00 - cls.base : 0x645ACF00 - cls.base + 0xCEE64])
        mu.mem_write(cls.preset_va, cls.preset_raw)
        mu.mem_write(cls.ext_base, struct.pack("<I", 0xE12FFF1E) * 0x800)
        mu.mem_write(cls.ret_base, struct.pack("<I", 0xE12FFF1E) * 4)

        for kaddr in (0x603C44B8, 0x60257EFC, 0x60256B78):
            mu.hook_add(
                UC_HOOK_CODE,
                lambda uc, _a, _s, _d: (uc.reg_write(UC_ARM_REG_R0, 0), uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))),
                begin=kaddr,
                end=kaddr,
            )

        kernel_exports = {
            "arch_phys_to_noncache": 0x6011F130,
            "arch_phys_to_cache": 0x6011F07C,
            "arch_va_to_phys": 0x6011F410,
            "arch_va_to_noncache": 0x6011F354,
            "arch_va_to_cache": 0x6011F2A0,
            "arch_phys_to_va": 0x6011F1F4,
            "arch_phys_to_memtype": 0x6011F03C,
            "arch_va_to_memtype": 0x6011EFF4,
            "arch_phys_to_cachetype": 0x6011EF9C,
            "arch_va_to_cachetype": 0x6011EF40,
            "memcpy": 0x60258B80,
            "memset": 0x60259220,
        }

        ext_dict: dict[str, int] = {}
        ext_rev: dict[int, str] = {}
        uipc_fns, _, _ = cls._load_ko(mu, cls.uipc_raw, 0x00100000, cls.ext_base, ext_dict, ext_rev)
        bk_fns, _, _ = cls._load_ko(mu, cls.backup_raw, 0x00150000, cls.ext_base, ext_dict, ext_rev)
        near_known = {**uipc_fns, **bk_fns}
        combined_known = {**kernel_exports, **near_known}
        _, liro_secs, liro_elf = cls._load_ko(
            mu, cls.liro_raw, 0x00120000, cls.ext_base, ext_dict, ext_rev, near_known
        )
        cls.uipc_fns = uipc_fns

        for slot_idx in range(209):
            mu.mem_write(cls.svc_stub + 4 * slot_idx, b"\x00\x20\x70\x47")
        liro_syms = list(liro_elf.get_section_by_name(".symtab").iter_symbols())
        rel_init = liro_elf.get_section_by_name(".rel.init.data")
        init_data = liro_elf.get_section(rel_init["sh_info"]).data()
        linked_slots: dict[int, int] = {}
        for rel in rel_init.iter_relocations():
            off = rel["r_offset"]
            sym = liro_syms[rel["r_info_sym"]]
            shn = sym["st_shndx"]
            addend = struct.unpack_from("<I", init_data, off)[0]
            if isinstance(shn, int) and shn in liro_secs:
                linked_slots[off] = (liro_secs[shn] + sym["st_value"] + addend) & 0xFFFFFFFF
            elif sym.name in combined_known:
                linked_slots[off] = combined_known[sym.name]
        for slot_idx in range(209):
            off = 4 * slot_idx
            mu.mem_write(0x635C60D8 + off, struct.pack("<I", linked_slots.get(off, (cls.svc_stub + off) | 1)))

        mu.mem_write(cls.threads + 12, struct.pack("<I", cls.tasks))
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
            elif nm in ("__kmalloc", "vmalloc", "kzalloc", "kmem_cache_alloc", "alloc_fblock"):
                sz = 64 if nm == "alloc_fblock" else max(args[0], 16)
                ptr = (cls.kmalloc_cur[0] + 15) & ~15
                cls.kmalloc_cur[0] = ptr + sz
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

        kemco_tokens = [
            tok
            for ln in cls.kemco.decode("ascii").splitlines()
            if ln and not ln.startswith(("kemco", "*"))
            for tok in ln.split()
        ]
        memrsv_tokens = [tok.split("=", 1)[1] for tok in kemco_tokens if tok.startswith("memrsv=")]
        mu.mem_write(0x604F81A0, struct.pack("<I", 1))
        mu.mem_write(0x604F81A4, struct.pack("<I", 1))
        mu.mem_write(0x604F7838, struct.pack("<I", 3))
        mu.reg_write(UC_ARM_REG_R4, 0x603C7AE8)
        mu.reg_write(UC_ARM_REG_SP, cls.threads + 0x1F00)
        mu.emu_start(0x60491A58, 0x60491AA4)
        for idx, spec in enumerate(memrsv_tokens):
            mu.mem_write(cls.priv + 0x38000 + 64 * idx, spec.encode("ascii") + b"\0")
            cls._call_raw(0x60492D54, cls.priv + 0x38000 + 64 * idx)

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
        cls.kmalloc_snap = cls.kmalloc_cur[0]

    @classmethod
    def _call_raw(
        cls,
        fn_va: int,
        r0: int = 0,
        r1: int = 0,
        r2: int = 0,
        r3: int = 0,
        until: int | None = None,
        count: int = 3_000_000,
    ) -> int:
        stop = cls.ret_base if until is None else until
        cls.mu.mem_write(cls.tcb_va + 0x18, struct.pack("<I", 1))
        cls.mu.mem_write(cls.tcb_va + 0x24, struct.pack("<I", 8))
        cls.mu.reg_write(UC_ARM_REG_C13_C0_3, cls.tcb_va)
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
        self.mu.mem_write(self.priv, b"\x00" * 0x70000)
        self.kmalloc_cur[0] = self.kmalloc_snap
        self.stub_hits.clear()

    def _call_clean(self, fn_va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
        self.stub_hits.clear()
        rv = self._call_raw(fn_va | 1, r0, r1, r2, r3)
        self.assertEqual(self.stub_hits, [], f"unexpected unlinked service stub in {fn_va:#x}: {self.stub_hits}")
        self.assertEqual(self.mu.reg_read(UC_ARM_REG_SP), self.threads + 0x1F00)
        return rv

    def test_aip_pnl_sysnd_and_sndrmc_tags_spec_ready_zero_stubs(self) -> None:
        self._reset_vm()
        big = self.big_buf
        scr = self.priv + 0x10000

        # 1) AIP: all 9 functions owning all 10/10 [AIP] strings execute with stub_hits == []
        aip_obj = big + 0x1000
        self.mu.mem_write(aip_obj + 0x58, struct.pack("<I", 2))
        self.mu.mem_write(aip_obj + 0xFC, struct.pack("<I", 0x14001000))
        self.mu.mem_write(scr, struct.pack("<4I", 1, 100, 7, 0x74002000))
        self._call_clean(0x635D1438, aip_obj, scr)
        self._call_clean(0x639ED7F8, aip_obj, 0x74001000, 0x74002000, 0x74003000)
        self._call_clean(0x639ED8D4, aip_obj)
        self._call_clean(0x639EDAC8, aip_obj)
        self._call_clean(0x639EEAD8, big + 0x2000, big + 0x2400)
        self._call_clean(0x639EECCC, aip_obj, scr)
        self._call_clean(0x639EF428, big + 0x2000, big + 0x2400)
        self._call_clean(0x639EFB9C, big + 0x2000)
        self._call_clean(0x639EFC18, big + 0x2000, big + 0x2400)

        # 2) SYSND: all 5 functions owning all 11/11 referenced [SYSND] strings execute with stub_hits == []
        sysnd_obj = big + 0x4000
        sysnd_sub = big + 0x5000
        self.mu.mem_write(sysnd_sub + 0x34, struct.pack("<I", 0x14002000))
        for fn_va in (0x63614FF8, 0x636151DC, 0x636154D4, 0x63615720, 0x6361630C):
            self._call_clean(fn_va, sysnd_obj, sysnd_sub)

        # 3) SndRMC: all 16/16 [SndRMC] functions execute with stub_hits == []
        rmc_obj = big + 0x10000
        vptr = big + 0x20000
        self.mu.mem_write(vptr, struct.pack("<I", big + 0x20400) * 0x100)
        self.mu.mem_write(rmc_obj, struct.pack("<I", vptr) * 0x1800)
        for rmc_fn in (
            0x63650E64,
            0x6365107C,
            0x6365842C,
            0x63658758,
            0x636592D0,
            0x63664090,
            0x63664114,
        ):
            self._call_clean(rmc_fn, rmc_obj, big + 0x22000)

        rmc_obj2 = big + 0x24000
        self.mu.mem_write(rmc_obj2, struct.pack("<I", vptr) * 0x1800)
        self.mu.mem_write(rmc_obj2 + 0x68, b"\x01\x00\x00\x00")
        self.mu.mem_write(rmc_obj2 + 0x1178, struct.pack("<QIII", 0, 1000, big + 0x21000, 48000))
        self.mu.mem_write(rmc_obj2 + 0x4A48, struct.pack("<IIII", 1, big + 0x21200, 1, 1))
        self.mu.mem_write(big + 0x21200, struct.pack("<II", 0x12340000, 0x400))
        for rmc_fn in (0x6365C4A0, 0x6365C7C4, 0x6365D09C, 0x6365D304):
            self._call_clean(rmc_fn, rmc_obj2, big + 0x22000)

        # Plus the 5 SndRMC functions proven in E6001 (0x636515c8, 0x636516e0, 0x63651978, 0x63658c60, 0x63658d3c)
        rmc_e6001 = big + 0x2A000
        self.mu.mem_write(rmc_e6001, struct.pack("<I", vptr) * 0x400)
        for rmc_fn in (0x636515C8, 0x636516E0, 0x63651978, 0x63658C60, 0x63658D3C):
            self._call_clean(rmc_fn, rmc_e6001, big + 0x2E000)

        # 4) PNL: all 11 functions (37/37 strings) across inactive, cb == NULL, and cb != NULL paths
        cb_addr = scr + 0x500
        self.mu.mem_write(cb_addr, bytes.fromhex("01490860704700bf") + struct.pack("<I", scr + 0x520))
        for pnl_fn in (
            0x63A95B3C,
            0x63A95D18,
            0x63A99144,
            0x63A9B084,
            0x63A9B1EC,
            0x63A9B7A0,
            0x63A9BACC,
            0x63A9BD44,
            0x63A9BDEC,
            0x63A9C400,
            0x63AA023A,
        ):
            self._call_clean(pnl_fn, scr + 0x600, scr + 0x700)
        for fn_va, fval in ((0x63A9BD44, 0), (0x63A9BD44, 1), (0x63A9BDEC, 1), (0x63A9C400, 0)):
            self.mu.mem_write(0x644D2FC0 + 0x10, b"\x01")
            self.mu.mem_write(0x644991C7, bytes([fval]))
            self.mu.mem_write(0x644D2EB4 + 8, struct.pack("<I", cb_addr | 1))
            self._call_clean(fn_va)

    def test_8_s2e_functions_promoted_to_spec_ready_zero_stubs(self) -> None:
        self._reset_vm()
        big = self.big_buf
        obj = big + 0x30000
        sub = big + 0x38000
        self.mu.mem_write(sub, struct.pack("<I", sub + 0x400) * 0x100)
        self.mu.mem_write(obj, struct.pack("<I", sub) * 0x400)

        # 1) 0x6365323c: disabled (+0x1f8 == 0) and enabled (+0x1f8 == 1) paths
        self.mu.mem_write(obj + 0x1F8, b"\x00")
        self._call_clean(0x6365323C, obj, sub)
        self.mu.mem_write(obj + 0x4C + 0x10, struct.pack("<I", 48000))
        self.mu.mem_write(obj + 0x10 + 0x10, struct.pack("<I", 48000))
        self.mu.mem_write(obj + 0x1A8, struct.pack("<Q", 0x100))
        self.mu.mem_write(obj + 0x1F8, b"\x01")
        self._call_clean(0x6365323C, obj, sub)

        # 2) 0x63854690: +0xe0 == 0 and == 1 across +6 == 0, 0x1ff, 1
        self.mu.mem_write(0x645A5694, struct.pack("<I", big + 0x40000))
        self.mu.mem_write(big + 0x40000, struct.pack("<I", big + 0x40100))
        self.mu.mem_write(0x645A7848, struct.pack("<I", big + 0x40200))
        self.mu.mem_write(0x645A40CC, struct.pack("<I", big + 0x40300))
        self.mu.mem_write(big + 0x40300, struct.pack("<I", big + 0x40400))
        for e0_val in (0, 1):
            self.mu.mem_write(big + 0x40100 + 0xE0, struct.pack("<I", e0_val))
            for h6 in (0, 0x1FF, 5):
                self.mu.mem_write(big + 0x40500 + 6, struct.pack("<H", h6))
                self._call_clean(0x63854690, big + 0x40500)

        # 3) 0x639edd78 (counter <= 10 and > 10 + 0x639eddb8 + 0x639eddd8)
        for _ in range(12):
            self._call_clean(0x639EDD78, big + 0x41000)
        self._call_clean(0x639EDDB8)
        for mode_b in range(5):
            self.mu.mem_write(big + 0x41000 + 0x38, bytes([mode_b]))
            self._call_clean(0x639EDDD8, big + 0x41000)

        # 4) 0x639f1576 (all 6 sub-entries 0x639f1574..0x639f15f0)
        for sub_va in (0x639F1574, 0x639F1590, 0x639F15A8, 0x639F15C0, 0x639F15D8, 0x639F15F0):
            self._call_clean(sub_va, 0)

        # 5) 0x63a2b4d8 (entry 0x63a2b4d4)
        self._call_clean(0x63A2B4D4)

        # 6 & 7) 0x63a9bacc and 0x63a9bdec across cb == NULL and cb != NULL
        cb_addr = self.priv + 0x12000
        self.mu.mem_write(cb_addr, bytes.fromhex("01490860704700bf") + struct.pack("<I", self.priv + 0x12020))
        for cb_ptr in (0, cb_addr | 1):
            self.mu.mem_write(0x644D2FC0 + 0x10, b"\x01")
            self.mu.mem_write(0x644991C7, b"\x01")
            self.mu.mem_write(0x644D2EB4 + 8, struct.pack("<I", cb_ptr))
            self._call_clean(0x63A9BACC)
            self._call_clean(0x63A9BDEC)

        # 8) 0x63afa668
        self._call_clean(0x63AFA668, obj, sub, sub + 0x800)


if __name__ == "__main__":
    unittest.main()
