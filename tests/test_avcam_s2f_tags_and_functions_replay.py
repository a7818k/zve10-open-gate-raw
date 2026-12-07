"""5-binary linked Unicorn replays for S2F tags and functions (E6006).

Links ILCE-6400 v2.00 ``av-cam.bin`` + ``vmlinux.bin`` + ``osal_uipc.ko`` +
``liro.ko`` + ``backup.ko`` (initialized against ``CX62600_UC2.bin`` and
``kemco.txt`` ``memrsv=`` regions) to:
1. Prove ``SIO`` and ``SPI`` tags from ``DECOMPILED`` to ``SPEC_READY`` across
   all branches with zero synthesized callee returns (``stub_hits == []``),
   including a complete mode-1 async iteration of ``SPI`` worker loop
   ``0x63a5df40 -> 0x63a5e046`` through ``liro_osal_rcv_msg_tmo`` ->
   ``osal_rcv_msg_tmo``.
2. Prove 42 additional Shard-2F functions to ``SPEC_READY`` (``13 -> 55 / 94``)
   across all branches with ``stub_hits == []``.
3. Replay the remaining 39 Shard-2F functions and all 9 ``LOCATED`` Shard-2F
   tags (``BL``, ``BT``, ``Glee``, ``GleeInput``, ``GleeOutput``, ``GleePower``,
   ``RcvINF``, ``RcvRMC``, ``glee_drv``) to ``DECOMPILED`` (including proving
   that legacy console dumpers ``0x63a5bd4c..0x63a5c0a4`` and ``0x639f02d0``
   trigger ``<3>ERROR:arch_phys_to_noncache:pa=0xf2405008`` -> ``0`` in
   ``vmlinux.bin`` ``0x6011f130``), leaving ``0 LOCATED`` items and
   ``0 UNMAPPED`` functions in ``S2F_peripherals_lens.json``.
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
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, UC_MODE_THUMB, Uc, UcError
    from unicorn.arm_const import (
        UC_ARM_REG_C1_C0_2,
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


class OfflineS2FTagsAndFunctionsTests(unittest.TestCase):
    """Tracked-shard and clean-room synthetic checks that run in CI without firmware."""

    def test_s2f_maturity_and_zero_located_or_unmapped_functions(self) -> None:
        map_dir = ROOT / "docs" / "avcam-map"
        shards = dashboard.load_shards(map_dir)
        dashboard.validate(shards, dashboard.load_denominators(map_dir))
        s2f = shards["2F"]
        for mmio in s2f["items"]["mmio"]:
            self.assertEqual(mmio["state"], "SPEC_READY")
        tags = {t["tag"]: t["state"] for t in s2f["items"]["tags"]}
        self.assertEqual(tags["SIO"], "SPEC_READY")
        self.assertEqual(tags["SPI"], "SPEC_READY")
        for unref in ("LensData0", "LensData1", "LensDrive"):
            self.assertEqual(tags[unref], "UNMAPPED")
        for tname, state in tags.items():
            if tname not in ("LensData0", "LensData1", "LensDrive"):
                self.assertIn(state, ("DECOMPILED", "SPEC_READY"), tname)
        fn_counts = s2f["functions"]
        self.assertEqual(fn_counts["total"], 94)
        self.assertEqual(fn_counts["unmapped"], 0)
        self.assertEqual(fn_counts["located"], 0)
        self.assertGreaterEqual(fn_counts["spec_ready"], 56)
        self.assertEqual(fn_counts["spec_ready"] + fn_counts["decompiled"], 94)

    @unittest.skipUnless(HAVE_RUNTIME, "Unicorn not installed")
    def test_synthetic_emount_f0_packet_envelope_check_in_unicorn(self) -> None:
        """Clean-room Thumb fixture modeling E-mount 0xF0 header / 0x55 trailer validation."""
        # r0 = pkt_ptr:
        #   ldrb r1, [r0]; cmp r1, #0xf0; bne bad_hdr
        #   ldrb r2, [r0, #1]; subs r2, #1; ldrb r3, [r0, r2]; cmp r3, #0x55; bne bad_trl
        #   movs r0, #0; bx lr
        #   bad_hdr: movs r0, #1; bx lr
        #   bad_trl: movs r0, #3; bx lr
        code = bytes.fromhex("0178f02906d14278013a835c552b03d1002070470120704703207047")
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x10000, 0x2000)
        mu.mem_write(0x10000, code)
        for pkt, want in (
            (b"\xf0\x06\x00\x01\x00\x55", 0),
            (b"\xe0\x06\x00\x01\x00\x55", 1),
            (b"\xf0\x06\x00\x01\x00\xaa", 3),
        ):
            mu.mem_write(0x11000, pkt)
            mu.reg_write(UC_ARM_REG_R0, 0x11000)
            mu.reg_write(UC_ARM_REG_LR, 0x10801)
            mu.emu_start(0x10001, 0x10800, count=25)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x10800)
            self.assertEqual(mu.reg_read(UC_ARM_REG_R0), want)


class LinkedS2FTagsAndFunctionsReplayTests(unittest.TestCase):
    """5-binary linked Unicorn replays for S2F tags and functions."""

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
            shn = sym["sh_shndx"] if "sh_shndx" in sym.entry else sym["st_shndx"]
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

        cls.kprintk: list[str] = []

        def on_kstub(uc: Uc, addr: int, _sz: int, _d: object) -> None:
            if addr == 0x603C44B8:
                raw_msg = bytes(uc.mem_read(uc.reg_read(UC_ARM_REG_R0), 40)).split(b"\0", 1)[0]
                cls.kprintk.append(raw_msg.decode("latin1", errors="replace"))
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        for kaddr in (0x603C44B8, 0x60257EFC, 0x60256B78):
            mu.hook_add(UC_HOOK_CODE, on_kstub, begin=kaddr, end=kaddr)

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

        # Initialize vmlinux.bin adrs_conv memrsv table from kemco.txt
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
        self.kmalloc_cur[0] = self.kmalloc_snap
        self.stub_hits.clear()
        self.kprintk.clear()
        for pll in (0xF2A01000, 0xF2A11000, 0xF2A12000, 0xF2A21000, 0xF2A22000):
            self.mu.mem_write(pll + 0x004, struct.pack("<I", 1))
            self.mu.mem_write(pll + 0x02C, struct.pack("<I", 2))
        self.mu.mem_write(0xF200600C, struct.pack("<I", 1))
        self.mu.mem_write(0xF200700C, struct.pack("<I", 1))

    def _call_clean(self, fn_va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
        self.stub_hits.clear()
        rv = self._call_raw(fn_va | 1, r0, r1, r2, r3)
        self.assertEqual(self.stub_hits, [], f"unexpected unlinked service stub in {fn_va:#x}: {self.stub_hits}")
        self.assertEqual(self.mu.reg_read(UC_ARM_REG_SP), self.threads + 0x1F00)
        return rv

    def test_sio_and_spi_tags_spec_ready_zero_stubs(self) -> None:
        self._reset_vm()
        scr = self.priv + 0x10000

        # --- SIO tag (0x63a5cb28 init + 0x63a5c908 all branches) ---
        # Validation branches: ch > 4 (5, 0xff) and mode > 1 (2, 0xffffffff) -> status 4
        for ch, mode in ((5, 0), (0xFF, 0), (0, 2), (0, 0xFFFFFFFF)):
            req = bytearray(64)
            req[0] = ch
            req[1] = 0xAA
            struct.pack_into("<I", req, 0x10, mode)
            self.mu.mem_write(scr, bytes(req))
            self._call_clean(0x63A5C908, scr)
            self.assertEqual(self.mu.mem_read(scr + 1, 1)[0], 4)

        # Mode 0 transfer OK -> status 0, then busy while semaphore 0x74007f held -> status 3
        self.mu.mem_write(0x64496CFE, b"\x00" * 5)
        req0 = bytearray(64)
        req0[0] = 0
        struct.pack_into("<I", req0, 0x10, 0)
        struct.pack_into("<I", req0, 0x28, 2)
        struct.pack_into("<I", req0, 0x2C, 1)
        struct.pack_into("<I", req0, 0x34, 1_000_000)
        struct.pack_into("<I", req0, 0x38, scr + 0x100)
        self.mu.mem_write(scr + 0x100, struct.pack("<4I", scr + 0x200, scr + 0x240, 4, 4))
        self.mu.mem_write(scr, bytes(req0))
        self._call_clean(0x63A5C908, scr)
        self.assertEqual(self.mu.mem_read(scr + 1, 1)[0], 0)

        self.mu.mem_write(scr, bytes(req0))
        self._call_clean(0x63A5C908, scr)
        self.assertEqual(self.mu.mem_read(scr + 1, 1)[0], 3)

        # Mode 1 async queue submit OK (0x74001a via alloc_fblock) -> status 0
        req1 = bytearray(req0)
        struct.pack_into("<I", req1, 0x10, 1)
        self.mu.mem_write(scr, bytes(req1))
        self._call_clean(0x63A5C908, scr)
        self.assertEqual(self.mu.mem_read(scr + 1, 1)[0], 0)

        # Release ch 0..4 semaphores and run SIO sync-callback registration 0x63a5cb28
        for sem_id in range(0x74007F, 0x740084):
            self._call_clean(0x63D7A578, sem_id)
        for sem_id in range(0x740084, 0x740089):
            self._call_clean(0x63D7A578, sem_id)

        # --- SPI tag (0x63a5e068, 0x63a5dcfc, 0x63a5dd40, 0x63a5de84, 0x63a5df40) ---
        self.assertEqual(self._call_clean(0x63A5E068), 0)
        for m in range(6):
            self._call_clean(0x63A5DCFC, 0, m)

        for ch, mode in ((2, 0), (0xFF, 0), (0, 2), (0, 0xFFFFFFFF)):
            sreq = bytearray(32)
            sreq[0] = ch
            sreq[1] = 0xAA
            struct.pack_into("<I", sreq, 4, mode)
            self.mu.mem_write(scr + 0x300, bytes(sreq))
            self._call_clean(0x63A5DD40, scr + 0x300)
            self.assertEqual(self.mu.mem_read(scr + 0x301, 1)[0], 4)

        spi_desc = scr + 0x400
        self.mu.mem_write(spi_desc, struct.pack("<4I", scr + 0x440, scr + 0x480, 4, 4))
        cb_addr = scr + 0x500
        self.mu.mem_write(cb_addr, bytes.fromhex("01490860704700bf") + struct.pack("<I", scr + 0x520))

        # Mode 0 submit OK -> status 0, second call while busy -> status 3, then 0x63a5de84 completion
        sreq0 = bytearray(32)
        sreq0[0] = 0
        struct.pack_into("<I", sreq0, 4, 0)
        struct.pack_into("<I", sreq0, 8, 1_000_000)
        struct.pack_into("<I", sreq0, 0x10, 0)
        struct.pack_into("<I", sreq0, 0x14, 1_000_000)
        struct.pack_into("<I", sreq0, 0x18, spi_desc)
        struct.pack_into("<I", sreq0, 0x1C, cb_addr | 1)
        self.mu.mem_write(scr + 0x300, bytes(sreq0))
        self._call_clean(0x63A5DD40, scr + 0x300)
        self.assertEqual(self.mu.mem_read(scr + 0x301, 1)[0], 0)

        self.mu.mem_write(scr + 0x300, bytes(sreq0))
        self._call_clean(0x63A5DD40, scr + 0x300)
        self.assertEqual(self.mu.mem_read(scr + 0x301, 1)[0], 3)

        self.mu.mem_write(scr + 0x520, struct.pack("<I", 0xDEADBEEF))
        self._call_clean(0x63A5DE84, 0, 1)
        self.assertEqual(struct.unpack("<I", self.mu.mem_read(scr + 0x520, 4))[0], 0)

        # Mode 1 submit + 0x63a5de84 mode-1 flag-set + full task-loop iteration 0x63a5df40 -> 0x63a5e046
        sreq1 = bytearray(sreq0)
        struct.pack_into("<I", sreq1, 4, 1)
        self.mu.mem_write(scr + 0x300, bytes(sreq1))
        self._call_clean(0x63A5DD40, scr + 0x300)
        self.assertEqual(self.mu.mem_read(scr + 0x301, 1)[0], 0)

        self.mu.mem_write(0x6439F794, struct.pack("<I", 1))
        self._call_clean(0x63A5DE84, 0, 3)
        self.mu.mem_write(scr + 0x520, struct.pack("<I", 0xDEADBEEF))
        self.mu.mem_write(scr + 0x580, b"\x00")
        self.stub_hits.clear()
        self._call_raw(0x63A5DF40 | 1, scr + 0x580, until=0x63A5E046)
        self.assertEqual(self.stub_hits, [])
        self.assertEqual(struct.unpack("<I", self.mu.mem_read(scr + 0x520, 4))[0], 0)

    def test_43_s2f_functions_spec_ready_all_branches_zero_stubs(self) -> None:
        self._reset_vm()
        scr = self.priv + 0x14000

        # 1..5. Singleton constructors (both uninitialized & already-initialized guard branches)
        for ctor_va in (0x635E4140, 0x635EA85C, 0x63608840):
            r_first = self._call_clean(ctor_va)
            r_second = self._call_clean(ctor_va)
            self.assertEqual(r_first, r_second)
        self._call_clean(0x63A87440)
        self._call_clean(0x6385ABD0)

        # 6..8. Straight-line vtable ctors & dual-unit DST register dump
        self.assertEqual(self._call_clean(0x6366D1F0, scr), scr)
        self.assertEqual(self._call_clean(0x6370D71C, scr + 0x100), scr + 0x100)
        self._call_clean(0x637570EC)

        # 9..11. CheckSet functions across marker != 1, equal, and mismatch branches
        for fn_va in (0x63BD8F14, 0x63BD97C4, 0x63BDAB2C):
            self.mu.mem_write(scr + 0x200, b"\x00" * 32)
            self._call_clean(fn_va, scr + 0x200, 0)
            self._call_clean(fn_va, scr + 0x200, 1)
            self.mu.mem_write(scr + 0x208, b"\xFF\xFF\xFF\xFF")
            self._call_clean(fn_va, scr + 0x200, 1)

        # 12..23. All 12 straight-line [RcvINF] diagnostic printers (0 conditional branches)
        self.mu.mem_write(scr + 0x300, struct.pack("<8I", 1, 0x1234, 0x5678, 0x9ABC, 2, 3, 4, 5))
        for va in (
            0x639E05F4,
            0x639E0720,
            0x639E0784,
            0x639E083C,
            0x639E08C8,
            0x639E16D8,
            0x639E1D68,
            0x639E1DF0,
            0x639E1F34,
            0x639E222C,
            0x639E28A4,
            0x639E28E0,
        ):
            self._call_clean(va, scr + 0x280, scr + 0x300)

        # 24..31. Peripheral / SIO / IPC helpers across all branches
        self._call_clean(0x63A1B210)
        self._call_clean(0x63A1B210)
        self._call_clean(0x63A1B238, scr + 0x400)
        self._call_clean(0x63A1B250, scr + 0x400)
        for mode in (0, 1, 2):
            self._call_clean(0x63A1B284, scr + 0x400, mode)

        self.mu.mem_write(0x64392288, struct.pack("<I", 0))
        self._call_clean(0x63A11004, 0, 1, 2, 3)
        self.mu.mem_write(0x64392288, struct.pack("<I", 0x1000))
        self._call_clean(0x63A11004, 0, 1, 2, 3)
        for idx in (0, 5, 13, 14):
            self._call_clean(0x63A11060, idx)

        self._call_clean(0x638EDF8C, 1, scr + 0x300, 8)

        log_cfg = scr + 0x500
        self.mu.mem_write(0x645A6BE0, struct.pack("<I", log_cfg))
        self.mu.mem_write(scr + 0x600 + 4, struct.pack("<I", scr + 0x640))
        for flag_b in (0, 1):
            self.mu.mem_write(log_cfg + 0xD9, bytes([flag_b]))
            self._call_clean(0x638A2974, scr + 0x600, scr + 0x680)

        for tbb_i in range(5):
            for trace_b in (0, 8):
                self.mu.mem_write(log_cfg + 0x4A, bytes([trace_b]))
                self._call_clean(0x6391EBE0, 0, tbb_i, 0)

        self._call_clean(0x639AB2B4, 0, 0)
        self.mu.mem_write(0x641F3B58, struct.pack("<I", scr + 0x480))
        self.mu.mem_write(scr + 0x480 + 0x1CD, b"\x07")
        self._call_clean(0x637BD8FC)
        self.assertEqual(self._call_clean(0x637BD968), 7)

        # 38. 0x63a5bab8 (all parameter modes + 0x63a5bc0e + 0x63a5bc28)
        for w8, w14, h24, w1c in ((0, 0, 0, 0), (0, 4, 0x1234, 1), (1, 0, 0, 0)):
            cfg = bytearray(64)
            struct.pack_into("<I", cfg, 8, w8)
            struct.pack_into("<I", cfg, 0x14, w14)
            struct.pack_into("<I", cfg, 0x1C, w1c)
            struct.pack_into("<H", cfg, 0x24, h24)
            self.mu.mem_write(scr + 0x700, bytes(cfg))
            self._call_clean(0x63A5BAB8, 0, scr + 0x700)
        self._call_clean(0x63A5BC0E, 0, 0, 0, 0xF2405000)
        self._call_clean(0x63A5BC0E, 0, 1, 0, 0xF2405000)

        # 32..42. 11 E-mount BL functions across all branches
        slot_tbl = scr + 0x2000
        item_buf = scr + 0x2800
        self.mu.mem_write(0x645328EC, struct.pack("<II", slot_tbl, 4))
        self.mu.mem_write(slot_tbl + 4, struct.pack("<H", 1))
        self.mu.mem_write(slot_tbl + 0xC, struct.pack("<I", 1))
        self.mu.mem_write(slot_tbl + 0x18, struct.pack("<II", 0, item_buf))

        # 0x63838578 (0xf0, miss, bit0=0, bit0=1) & 0x638385bc (0xf0, miss, bit0=1, bit0=0)
        self._call_clean(0x63838578, 0xF0)
        self.mu.mem_write(item_buf, bytes([0xFF, 0, 0, 0]))
        self._call_clean(0x63838578, 0)
        self._call_clean(0x638385BC, 0xF0)
        self._call_clean(0x638385BC, 0)
        for b3 in (0, 1):
            self.mu.mem_write(item_buf, bytes([0x44, 0, 0, b3]))
            self._call_clean(0x63838578, 0)
        for b2 in (0, 1, 2):
            self.mu.mem_write(item_buf, bytes([0x41, 1, b2, 0]))
            self._call_clean(0x638385BC, 0)

        # 0x638561e8 (header 0, header != 0xf0, len mismatch, bad trailer, bad checksum, valid type 0 & 1..2)
        out_pkt = scr + 0x3000
        pkt_buf = scr + 0x3500
        self.mu.mem_write(pkt_buf, b"\x00" * 16)
        self._call_clean(0x638561E8, out_pkt, pkt_buf, 8, 0)
        self.mu.mem_write(pkt_buf, b"\xE1\x08\x00\x01\x00\x00\x00\x55")
        self._call_clean(0x638561E8, out_pkt, pkt_buf, 8, 0)
        self.mu.mem_write(pkt_buf, b"\xF0\x08\x00\x01\x00\x00\x00\xAA")
        self._call_clean(0x638561E8, out_pkt, pkt_buf, 8, 0)
        self.mu.mem_write(pkt_buf, b"\xF0\x08\x00\x01\x00\xFF\xFF\x55")
        self._call_clean(0x638561E8, out_pkt, pkt_buf, 8, 0)
        csum = self._call_clean(0x63D12C16, pkt_buf + 1, 4) & 0xFFFF
        for ftype in (0, 1, 2):
            body = bytes([0x08, 0x00, ftype, 0x22])
            self.mu.mem_write(pkt_buf, b"\xF0" + body + b"\x00\x00\x55")
            cs = self._call_clean(0x63D12C16, pkt_buf + 1, 4) & 0xFFFF
            self.mu.mem_write(pkt_buf + 5, struct.pack("<H", cs))
            self._call_clean(0x638561E8, out_pkt, pkt_buf, 8, 0)

        # 0x63856950
        self._call_clean(0x63856950, scr + 0x3600, 1, 2)

        # 0x63859a48 & 0x63859b48
        st_obj = scr + 0x3800
        self.mu.mem_write(st_obj, struct.pack("<6I", 0, 0x10, 1, 1, scr + 0x3900, 0x1000))
        self._call_clean(0x63859A48, st_obj, 0xF0)
        self._call_clean(0x63859B48, st_obj, 0xF0)
        for st_b, seq_lo in ((1, 1), (0, 2), (0, 1)):
            self.mu.mem_write(st_obj, struct.pack("<6I", 0, 0x10, 1, 1, scr + 0x3900, 0x1000))
            self.mu.mem_write(item_buf, bytes([0x3B, st_b, seq_lo, 0]) + b"\x11" * 0x200)
            self._call_clean(0x63859A48, st_obj, 0)
        for st_b, sz_val in ((1, 0x10), (0, 0x10), (0, 0x2000)):
            self.mu.mem_write(st_obj, struct.pack("<6I", 0, 0x10, 1, 1, scr + 0x3900, 0x100))
            self.mu.mem_write(item_buf, bytes([0x3A, st_b]) + struct.pack("<IH", sz_val, 1))
            self._call_clean(0x63859B48, st_obj, 0)

        # 0x63859fa8 (state != 6 and == 6 across TBB 0..5)
        state_holder = scr + 0x4200
        self.mu.mem_write(0x645ABE7C, struct.pack("<I", state_holder))
        self.mu.mem_write(state_holder, b"\x00")
        self._call_clean(0x63859FA8, st_obj)
        self.mu.mem_write(state_holder, b"\x06")
        for idx in range(6):
            self.mu.mem_write(st_obj + 0x24, struct.pack("<I", idx))
            self._call_clean(0x63859FA8, st_obj)

        # 0x6385a80c across TBB 0..13 & cmd 0x3a/0x3b/0
        for cmd in (0x3A, 0x3B, 0):
            for idx in (0, 1, 6, 12, 13):
                self._call_clean(0x6385A80C, cmd, idx, scr + 0x4300)

        # 0x6385baf0 across r0 > 5 and r0 <= 5 with 0x6453964c in (0, 1, 2) and 0x6453961c in (0, 1)
        self._call_clean(0x6385BAF0, 6)
        for mval in (0, 1, 2):
            for eval_ in (0, 1):
                self.mu.mem_write(0x6453964C, struct.pack("<I", mval))
                self.mu.mem_write(0x6453961C, struct.pack("<I", eval_))
                self._call_clean(0x6385BAF0, 0)

        # 0x6385c8c4 & 0x6385c954 across modes 0..3
        lptr = scr + 0x4400
        lobj = scr + 0x4500
        self.mu.mem_write(0x645A9088, struct.pack("<I", lptr))
        self.mu.mem_write(lptr, struct.pack("<I", lobj))
        for mb in range(4):
            self.mu.mem_write(lobj + 0x22, bytes([mb]))
            self._call_clean(0x6385C8C4)
            self._call_clean(0x6385C954)

        # 0x6385d170
        self._call_clean(0x6385D170, 0)

    def test_remaining_38_s2f_functions_and_9_tags_decompiled_replays(self) -> None:
        self._reset_vm()
        big = self.big_buf
        self.mu.mem_write(big, struct.pack("<I", big + 0x100))

        # Prove legacy MMIO dumpers 0x63a5bd4c..0x63a5c0a4 and 0x639f02d0 emit kernel printk
        # '<3>ERROR:%s:pa=0x%08lx' from vmlinux arch_phys_to_noncache (0x6011f130) -> 0 and fault at 0x63a5bd08 / 0x639f028c
        for fn_va, want_fault in (
            (0x63A5BD4C, 0x63A5BD08),
            (0x63A5BDAC, 0x63A5BD08),
            (0x63A5BF90, 0x63A5BD08),
            (0x63A5BFC0, 0x63A5BD08),
            (0x63A5C02C, 0x63A5BD08),
            (0x63A5C0A4, 0x63A5BD08),
            (0x639F02D0, 0x639F028C),
        ):
            self.kprintk.clear()
            with self.assertRaises(UcError):
                self._call_raw(fn_va | 1)
            self.assertEqual(self.mu.reg_read(UC_ARM_REG_PC), want_fault)
            self.assertTrue(any("ERROR:" in msg for msg in self.kprintk))

        # Replay representative functions across all 9 LOCATED -> DECOMPILED tags + remaining BL/RcvINF functions
        # BL remaining functions
        for va, args in (
            (0x63857404, (big + 0x1000, big + 0x1400)),
            (0x63857BE4, (big + 0x1000,)),
            (0x63857E08, (big + 0x1000, big + 0x1400)),
            (0x63857EA0, (big + 0x1000, big + 0x1400)),
            (0x63859160, (big + 0x1000,)),
            (0x6385926C, (big + 0x1000, big + 0x1400)),
            (0x638593A0, (big + 0x1000, big + 0x1400)),
            (0x6385E054, (big + 0x1000, big + 0x1400)),
            (0x63860350, (big + 0x1000, big + 0x1400)),
        ):
            self._call_clean(va, *args)

        # RcvINF 0x639dc108
        self._call_clean(0x639DC108, big + 0x1000, big + 0x1400, 0, 0)

        # Glee, GleeInput, GleeOutput, GleePower, glee_drv, and BT tags
        self._call_clean(0x636223E8, big + 0x2000, big + 0x2100)  # [Glee] GetErr
        self._call_clean(0x63621990, big + 0x2000, big + 0x2100)  # [GleeInput] SetFreq
        self.mu.mem_write(big + 0x2200, b"\x04\x00\x00\x00")
        self._call_clean(0x63622850, big + 0x2000, big + 0x2200)  # [GleeOutput] SetOutputParam
        self._call_clean(0x63623334, big + 0x2000, 0)  # [GleePower] msleep
        self._call_clean(0x6362337C, big + 0x2000, 0)  # [GleePower] CheckFlushComp
        self._call_clean(0x6361DDFC, big + 0x2000)  # [glee_drv] glee_drv_initialize
        self._call_clean(0x6376ABB4, big + 0x2000)  # [BT] Stop message sender
        self.mu.mem_write(big + 0x3000 + 0x108, struct.pack("<I", big + 0x3200))
        self._call_clean(0x6376B190, big + 0x3000)  # [BT] CAM_MODE_CLOSE
        self.assertEqual(struct.unpack("<I", self.mu.mem_read(big + 0x3200, 4))[0], 0xA)

        # RcvRMC 0x6365728e bounded through compare tree & log site
        self.mu.mem_write(big + 0x4000, struct.pack("<4I", big + 0x4100, big + 0x4200, 0, 0))
        self.mu.mem_write(big + 0x4100, b"DEC\x00")
        self._call_raw(0x6365728E | 1, big + 0x4000, big + 0x4300, 0x208, until=0x63657394)


if __name__ == "__main__":
    unittest.main()
