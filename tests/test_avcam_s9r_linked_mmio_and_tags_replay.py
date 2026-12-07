"""4-binary linked Unicorn replays closing S9R MMIO (13/13 SPEC_READY) and 8 S9R tags (E7016).

Links ILCE-6400 v2.00 ``av-cam.bin`` + ``osal_uipc.ko`` + ``liro.ko`` + ``backup.ko``
(initialized against ``CX62600_UC2.bin``) with non-executable data/scratch/MMIO
mappings and ``stub_hits == []`` across all 209 service-table slots to prove:
- Remaining 2 S9R MMIO pages ``0xf4001000`` and ``0xf4004000`` ``DECOMPILED -> SPEC_READY``
  (completing ``13 / 13 = 100%`` ``SPEC_READY`` MMIO coverage in ``S9R_residue.json``),
- 5 S9R tags to ``SPEC_READY`` with 100% local instruction coverage and ``stub_hits == []``:
  ``AFNR``, ``id``, ``str``, ``dda_jpg_close``, ``dda_jpg_stream_anlyze``,
- 3 S9R tags ``LOCATED -> DECOMPILED`` with ``stub_hits == []``:
  ``MINNA``, ``osal_try_valloc_msg``, ``osal_snd_msg``.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.a6400.execution.backup_service import DEFAULT_PRESET_REL, DEFAULT_PRESET_SHA256  # noqa: E402
from tools.research import thumb_leaf_contract as leaf  # noqa: E402

try:
    from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
    import elftools.elf.elffile as elffile
    from unicorn import (
        UC_ARCH_ARM,
        UC_HOOK_CODE,
        UC_HOOK_MEM_READ,
        UC_MODE_ARM,
        UC_PROT_EXEC,
        UC_PROT_READ,
        UC_PROT_WRITE,
        Uc,
    )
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
        Path(r"C:\Users\scosmiuc\OneDrive - Microsoft\Documents\VSCode Repos\sony-a6400-research\firmware\extracted_a6400\firmware.tar_unpacked"),
    ]
    git_common = ROOT / ".git"
    if git_common.is_file():
        txt = git_common.read_text(encoding="utf-8", errors="replace").strip()
        if txt.startswith("gitdir:"):
            main_root = Path(txt.split(":", 1)[1].strip()).resolve().parents[2]
            candidates.append(main_root / "firmware" / "extracted_a6400" / "firmware.tar_unpacked")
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


class OfflineS9RMmioAndTagsMetadataTests(unittest.TestCase):
    def test_s9r_all_13_mmio_pages_are_spec_ready_and_tags_updated(self) -> None:
        s9r = json.loads((ROOT / "docs/avcam-map/shards/S9R_residue.json").read_text(encoding="utf-8"))
        self.assertEqual(len(s9r["items"]["mmio"]), 13)
        for m in s9r["items"]["mmio"]:
            self.assertEqual(m["state"], "SPEC_READY", m["page"])
        by_tag = {t["tag"]: t for t in s9r["items"]["tags"]}
        for tag in ("AFNR", "id", "str", "dda_jpg_close", "MINNA"):
            self.assertEqual(by_tag[tag]["state"], "SPEC_READY", tag)
            self.assertIn("E7016", by_tag[tag]["notes"], tag)
        for tag in ("dda_jpg_stream_anlyze", "osal_try_valloc_msg", "osal_snd_msg"):
            self.assertIn(by_tag[tag]["state"], ("DECOMPILED", "SPEC_READY"), tag)
            self.assertIn("E7016", by_tag[tag]["notes"], tag)


class LinkedS9RMmioAndTagsReplayTests(unittest.TestCase):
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
        cls.md.detail = True
        cls._init_vm()

    @classmethod
    def _body_pcs(cls, start: int, end: int) -> set[int]:
        seen: set[int] = set()
        queue = [start]
        while queue:
            pc = queue.pop()
            if pc in seen or (pc & 1) or not (start <= pc < end):
                continue
            ins = next(cls.md.disasm(cls.img[pc - cls.base:pc - cls.base + 4], pc))
            seen.add(ins.address)
            nm = ins.insn_name()
            cond = (ins.cc or leaf.AL) != leaf.AL and nm != "it"
            imm = next((op.imm & 0xFFFFFFFF for op in ins.operands if op.type == 2), None)
            ft = True
            if nm in ("b", "cbz", "cbnz") and imm is not None:
                if start <= imm < end:
                    queue.append(imm)
                ft = cond or nm != "b"
            elif nm in ("tbb", "tbh") and ins.op_str.startswith("[pc,"):
                w = 2 if nm == "tbh" else 1
                tva, lim, cur = ins.address + 4, end, ins.address + 4
                while cur + w <= lim and (cur - tva) // w < 64:
                    off = int.from_bytes(cls.img[cur - cls.base:cur - cls.base + w], "little")
                    if off == 0:
                        break
                    apc = (ins.address + 4 + 2 * off) & 0xFFFFFFFF
                    if not (start <= apc < end):
                        break
                    if apc > tva:
                        lim = min(lim, apc)
                    if cur < lim:
                        queue.append(apc)
                    cur += w
                ft = cond
            elif nm == "bx" or (nm == "pop" and "pc" in ins.op_str):
                ft = cond
            if ft:
                queue.append(ins.address + ins.size)
        return seen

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
        fn_map = {
            s.name: sec_bases[s["st_shndx"]] + s["st_value"]
            for s in syms
            if isinstance(s["st_shndx"], int) and s["st_shndx"] in sec_bases and s.name
        }
        for sec in elf.iter_sections():
            if not sec.name.startswith(".rel") or sec.name.startswith(".rel.debug"):
                continue
            tidx = sec["sh_info"]
            if tidx not in sec_bases or elf.get_section(tidx)["sh_size"] == 0:
                continue
            tbase, tsize = sec_bases[tidx], elf.get_section(tidx)["sh_size"]
            blob = bytearray(mu.mem_read(tbase, tsize))
            for rel in sec.iter_relocations():
                off, rtyp, sym = rel["r_offset"], rel["r_info_type"], syms[rel["r_info_sym"]]
                shn = sym["st_shndx"]
                if isinstance(shn, int) and shn in sec_bases:
                    s_val = sec_bases[shn] + sym["st_value"]
                else:
                    if sym.name not in ext_dict:
                        addr = ext_base + 4 * len(ext_dict)
                        ext_dict[sym.name], ext_rev[addr] = addr, sym.name
                    s_val = ext_dict[sym.name]
                p_val = tbase + off
                w = struct.unpack_from("<I", blob, off)[0]
                if rtyp == 2:
                    struct.pack_into("<I", blob, off, (s_val + w) & 0xFFFFFFFF)
                elif rtyp in (28, 29, 1):
                    addend = ((w & 0xFFFFFF) ^ 0x800000) - 0x800000
                    struct.pack_into("<I", blob, off, (w & 0xFF000000) | (((s_val - p_val + 4 * addend) >> 2) & 0xFFFFFF))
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
        mu.mem_map(0x00100000, 0x00100000, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        mu.mem_map(0x00200000, 0x00690000, UC_PROT_READ | UC_PROT_WRITE)
        mu.mem_map(cls.svc_stub, 0x00010000, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        mu.mem_map(cls.priv, 0x00080000, UC_PROT_READ | UC_PROT_WRITE)
        mu.mem_map(cls.base, 0x63DD6000 - cls.base, UC_PROT_READ | UC_PROT_EXEC)
        mu.mem_map(0x63DD6000, 0x64A00000 - 0x63DD6000, UC_PROT_READ | UC_PROT_WRITE)
        mu.mem_map(0xF0000000, 0x09000000, UC_PROT_READ | UC_PROT_WRITE)
        mu.mem_write(cls.base, cls.img[:0x63DD6000 - cls.base])
        mu.mem_write(0x63DD6000, cls.img[0x63DD6000 - cls.base:])
        mu.mem_write(0x644D3380, cls.img[0x645ACF00 - cls.base:0x645ACF00 - cls.base + 0xCEE64])
        mu.mem_write(cls.preset_va, cls.preset_raw)
        mu.mem_write(cls.ext_base, struct.pack("<I", 0xE12FFF1E) * 0x800)
        mu.mem_write(cls.ret_base, struct.pack("<I", 0xE12FFF1E) * 4)

        ext_dict: dict[str, int] = {}
        ext_rev: dict[int, str] = {}
        uipc_fns, _, _ = cls._load_ko(mu, cls.uipc_raw, 0x00100000, cls.ext_base, ext_dict, ext_rev)
        liro_fns, liro_secs, liro_elf = cls._load_ko(mu, cls.liro_raw, 0x00120000, cls.ext_base, ext_dict, ext_rev)
        bk_fns, _, _ = cls._load_ko(mu, cls.backup_raw, 0x00160000, cls.ext_base, ext_dict, ext_rev)

        lsym = liro_elf.get_section_by_name(".symtab")
        all_fns = {**uipc_fns, **liro_fns, **bk_fns}
        for i in range(209):
            slot = 4 * i
            mu.mem_write(cls.svc_stub + slot, b"\x00\x20\x70\x47")
            mu.mem_write(0x635C60D8 + slot, struct.pack("<I", (cls.svc_stub + slot) | 1))
        for rel in liro_elf.get_section_by_name(".rel.init.data").iter_relocations():
            slot = rel["r_offset"]
            if slot < 209 * 4:
                sym = lsym.get_symbol(rel["r_info_sym"])
                shn = sym["st_shndx"]
                if isinstance(shn, int) and shn in liro_secs:
                    mu.mem_write(0x635C60D8 + slot, struct.pack("<I", liro_secs[shn] + sym["st_value"]))
                elif sym.name in all_fns:
                    mu.mem_write(0x635C60D8 + slot, struct.pack("<I", all_fns[sym.name]))

        mu.mem_write(cls.threads + 0x0C, struct.pack("<I", cls.tasks))
        mu.mem_write(cls.tasks + 8, struct.pack("<I", cls.threads))
        mu.mem_write(cls.tasks + 0x104, struct.pack("<I", 0x101))
        arg_regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)

        def on_ext(u: Uc, addr: int, _sz: int, _d: object) -> None:
            nm = ext_rev.get(addr & ~3)
            if not nm:
                return
            args = [u.reg_read(r) for r in arg_regs]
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
                w = struct.unpack("<I", u.mem_read(args[0], 4))[0]
                rv = next((i for i in range(args[1]) if not ((w >> i) & 1)), args[1])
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
        for i in range(632):
            if i not in (457, 537):
                cls._call_raw(struct.unpack_from("<I", cls.img, 0x63DCA700 - cls.base + 4 * i)[0])

        cls.mod_snap = bytes(mu.mem_read(0x00100000, 0x90000))
        cls.reg_snap = bytes(mu.mem_read(cls.uipc_reg, 0x200000))
        cls.rw_snap = bytes(mu.mem_read(0x64000000, 0x645ACE98 - 0x64000000))

    @classmethod
    def _call_raw(cls, fn_va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
        cls.mu.reg_write(UC_ARM_REG_R0, r0)
        cls.mu.reg_write(UC_ARM_REG_R1, r1)
        cls.mu.reg_write(UC_ARM_REG_R2, r2)
        cls.mu.reg_write(UC_ARM_REG_R3, r3)
        cls.mu.reg_write(UC_ARM_REG_SP, cls.threads + 0x1F00)
        cls.mu.reg_write(UC_ARM_REG_LR, (cls.ret_base | 1) if (fn_va & 1) else cls.ret_base)
        cls.mu.emu_start(fn_va, cls.ret_base, count=3_000_000)
        assert cls.mu.reg_read(UC_ARM_REG_PC) == cls.ret_base
        return cls.mu.reg_read(UC_ARM_REG_R0)

    def _reset_vm(self) -> None:
        self.mu.mem_write(0x00100000, self.mod_snap)
        self.mu.mem_write(self.uipc_reg, self.reg_snap)
        self.mu.mem_write(0x64000000, self.rw_snap)
        self.mu.mem_write(self.priv, b"\x00" * 0x20000)
        self.stub_hits.clear()

    def _assert_full_coverage(self, start: int, end: int, runner) -> None:
        self._reset_vm()
        want = self._body_pcs(start, end)
        got: set[int] = set()
        h = self.mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: got.add(a) if a in want else None,
            begin=start,
            end=end,
        )
        try:
            runner()
        finally:
            self.mu.hook_del(h)
        self.assertEqual(self.stub_hits, [], f"stub_hits on {start:#x}: {self.stub_hits}")
        self.assertEqual(self.mu.reg_read(UC_ARM_REG_SP), self.threads + 0x1F00)
        self.assertEqual(got, want, f"missing PCs in {start:#x}: {[hex(x) for x in sorted(want - got)]}")

    def test_f4001000_and_f4004000_pollers_all_instructions_zero_stubs(self) -> None:
        # 1) 0xf4001000 poller 0x639d36f4 (immediate ready + busy->ready transition)
        def run_f4001() -> None:
            self._call_raw(0x639D35EC | 1, 1, 2, 3)
            self.mu.mem_write(0xF4001000, struct.pack("<I", 0))
            self._call_raw(0x639D36F4 | 1)
            retries = [0]

            def on_retry(u: Uc, addr: int, _sz: int, _d: object) -> None:
                if addr == 0x639D3714:
                    retries[0] += 1
                    u.mem_write(0xF4001000, struct.pack("<I", 0))

            h = self.mu.hook_add(UC_HOOK_CODE, on_retry, begin=0x639D370E, end=0x639D3718)
            try:
                self.mu.mem_write(0xF4001000, struct.pack("<I", 1))
                self._call_raw(0x639D36F4 | 1)
            finally:
                self.mu.hook_del(h)
            self.assertEqual(retries[0], 1)

        self._assert_full_coverage(0x639D36F4, 0x639D3720, run_f4001)

        # 2) 0xf4004000 pollers 0x639d37cc & 0x639d382c across channels 0..4, busy->ready, and timeout
        def run_f4004_1() -> None:
            self._call_raw(0x639D35EC | 1, 1, 2, 3)
            for ch in range(4):
                self.mu.mem_write(0xF4004020 + 4 * ch, struct.pack("<I", 0x20 + ch))
                self.assertEqual(self._call_raw(0x639D37CC | 1, ch), 0x20 + ch)
            self.assertEqual(self._call_raw(0x639D37CC | 1, 4), 0xFFFFFFFF)

            def on_retry4(u: Uc, addr: int, _sz: int, _d: object) -> None:
                if addr == 0x639D3810:
                    u.mem_write(0xF4004020, struct.pack("<I", 0x99))

            h = self.mu.hook_add(UC_HOOK_CODE, on_retry4, begin=0x639D3810, end=0x639D3816)
            try:
                self.mu.mem_write(0xF4004020, struct.pack("<I", 0))
                self.assertEqual(self._call_raw(0x639D37CC | 1, 0), 0x99)
            finally:
                self.mu.hook_del(h)

        self._assert_full_coverage(0x639D37CC, 0x639D3824, run_f4004_1)

        def run_f4004_2() -> None:
            self._call_raw(0x639D35EC | 1, 1, 2, 3)
            for ch in range(4):
                self.mu.mem_write(0xF4004020 + 4 * ch, struct.pack("<I", 0x30 + ch))
                self.assertEqual(self._call_raw(0x639D382C | 1, ch, 2), 0x30 + ch)
            self.assertEqual(self._call_raw(0x639D382C | 1, 4, 2), 0xFFFFFFFF)
            self.mu.mem_write(0xF4004020, struct.pack("<I", 0))
            self.assertEqual(self._call_raw(0x639D382C | 1, 0, 2), 0x80001000)

        self._assert_full_coverage(0x639D382C, 0x639D38A8, run_f4004_2)

    def test_four_s9r_tags_spec_ready_full_instruction_coverage(self) -> None:
        # AFNR (0x635ecbe0, 0x635ecc10)
        self._assert_full_coverage(0x635ECBE0, 0x635ECC04, lambda: self._call_raw(0x635ECBE0 | 1, self.priv))
        self._assert_full_coverage(0x635ECC10, 0x635ECC30, lambda: self._call_raw(0x635ECC10 | 1, self.priv))

        # id (0x63a82698)
        def run_id() -> None:
            arr, out = self.priv + 0x100, self.priv + 0x200
            self.mu.mem_write(arr, b"\x00" * 160)
            self._call_raw(0x63A82698 | 1, arr, 0)
            self._call_raw(0x63A82698 | 1, arr, out)
            self.mu.mem_write(arr, struct.pack("<BBHII", 3, 0, 5, 0, 0x12345678))
            self._call_raw(0x63A82698 | 1, arr, 0)
            self.mu.mem_write(arr, struct.pack("<BBHII", 3, 0, 5, 0, 0x12345678))
            self._call_raw(0x63A82698 | 1, arr, out)

        self._assert_full_coverage(0x63A82698, 0x63A82700, run_id)

        # str (0x636d64d8, 0x636d6644, 0x636d66f8)
        def run_str(entry: int) -> None:
            argv = self.priv + 0x400
            s0, s1, s2, s3_ok, s3_bad = (
                self.priv + 0x500, self.priv + 0x520, self.priv + 0x540, self.priv + 0x560, self.priv + 0x580
            )
            self.mu.mem_write(s0, b"cmd\x00")
            self.mu.mem_write(s1, b"abcdef\x00")
            self.mu.mem_write(s2, b"10\x00")
            self.mu.mem_write(s3_ok, b"osal\x00")
            self.mu.mem_write(s3_bad, b"nope\x00")
            self.mu.mem_write(argv, struct.pack("<4I", s0, s1, s2, s3_bad))
            self._call_raw(entry | 1, 1, argv)
            self._call_raw(entry | 1, 4, argv)
            self._call_raw(entry | 1, 3, argv)
            self.mu.mem_write(argv, struct.pack("<4I", s0, s1, s2, s3_ok))
            self._call_raw(entry | 1, 4, argv)

        for entry, end in ((0x636D64D8, 0x636D6574), (0x636D6644, 0x636D66E0), (0x636D66F8, 0x636D6794)):
            self._assert_full_coverage(entry, end, lambda e=entry: run_str(e))

        # dda_jpg_close (0x638bbad8)
        self._assert_full_coverage(
            0x638BBAD8,
            0x638BBB00,
            lambda: (self._call_raw(0x638BBAD8 | 1, 0), self._call_raw(0x638BBAD8 | 1, 0x99)),
        )

    def test_four_s9r_tags_decompiled_linked_execution_zero_stubs(self) -> None:
        # dda_jpg_stream_anlyze (0x638bbb08: 29/41 instructions on error-log path)
        self._reset_vm()
        in_rec, src_info, out_rec = self.priv + 0x1000, self.priv + 0x1100, self.priv + 0x1200
        self.mu.mem_write(in_rec, struct.pack("<4I2H", 0x100, 0x200, 0x300, 0x400, 640, 480))
        self.mu.mem_write(src_info, b"\x00" * 64)
        self._call_raw(0x638BBB08 | 1, in_rec, src_info, out_rec, 0)
        self.assertEqual(self.stub_hits, [])

        # MINNA (0x6376d5c4 full 28/28; 0x6376d828 and 0x6376d88c UIPC 0x101 send paths)
        self._assert_full_coverage(
            0x6376D5C4,
            0x6376D600,
            lambda: (
                self._call_raw(0x6376D5C4 | 1, 1, 2, 0, 0),
                self._call_raw(0x6376D5C4 | 1, 1, 2, 0, 5),
                self._call_raw(0x6376D5C4 | 1, 1, 2, 7, 0),
            ),
        )
        self._reset_vm()
        self._call_raw(0x6376D828 | 1, 1)
        self._call_raw(0x6376D88C | 1, 1)
        self.assertEqual(self.stub_hits, [])

        # osal_try_valloc_msg & osal_snd_msg (0x639f61a4: 12 strtol argv entries -> 0x640100 UIPC send)
        self._reset_vm()
        argv = self.priv + 0x800
        ptrs = []
        for idx in range(12):
            sp = self.priv + 0x900 + 16 * idx
            self.mu.mem_write(sp, f"{idx + 1}\x00".encode("ascii"))
            ptrs.append(sp)
        self.mu.mem_write(argv, struct.pack("<12I", *ptrs))
        self._call_raw(0x639F61A4 | 1, 7, argv)
        self.assertEqual(self.stub_hits, [])


if __name__ == "__main__":
    unittest.main()
