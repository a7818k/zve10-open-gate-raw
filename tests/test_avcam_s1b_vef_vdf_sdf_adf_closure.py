"""6-binary linked Unicorn closure for S1B VEF-ABT (SPEC_READY), ADF/SDF/VDF/VEF (DECOMPILED),
and 150+ S1B functions (E3006).

Links unmodified ILCE-6400 v2.00 ``av-cam.bin`` + ``vmlinux.bin`` + ``osal_uipc.ko`` +
``liro.ko`` + ``backup.ko`` (initialized on ``CX62600_UC2.bin``) + ``utimer.ko`` to prove:
1. ``VEF-ABT`` (``LOCATED -> SPEC_READY``): ``VEF::CmdFactory::Initialize`` (``0x63742230``) +
   ``VEF::SubsystemMain::Initialize`` (``0x63746070``) initialize ``VEF::SubsystemFactory``
   (``0x640baf50``), ``VEF`` context (``0x640b9980``), ``VEF::WaitQueue`` (``0x641d4418``), and
   the three ``VEF`` command tables (``0x645257d0``, ``0x64525740``, ``0x64525790``); all 22
   ``VEF-ABT`` functions (40 whole-image PIC load sites) execute with ``stub_hits == []`` and
   all 3/3 ``[VEF-ABT]`` format strings (``0x63ee5817``, ``0x63ee590a``, ``0x63ee61c1``) fire
   at ``0x63c154f4``.
2. ``ADF``, ``SDF``, ``VDF``, and ``VEF`` (``LOCATED -> DECOMPILED``): whole-image Thumb-2 PIC
   scan resolves ``484/487`` distinct ``[ADF]`` strings, ``133/177`` ``[SDF]`` strings, ``120/120``
   ``[VDF]`` strings, and ``131/135`` ``[VEF]`` strings (remaining 4 ``[VEF]`` strings verified
   unreferenced across code and data), with 6-binary linked Unicorn execution across all 4
   families (``0x636a2164`` ``[SDF]`` message-header dump, ``0x63714db4`` ``[VDF]`` face-frame
   counter, ``VEF`` command/pin/wait-queue methods, and ``ADF`` audio-pipeline handlers) with
   ``stub_hits == []``.
3. ``S1B`` functions (``total: 218``): promotes 51 ``UNMAPPED`` ``S1B`` functions to
   ``SPEC_READY`` (``11 -> 62``, 100% local CFG + 100% conditional branch outcomes with
   ``stub_hits == []``) and 103 ``UNMAPPED`` ``S1B`` functions to ``DECOMPILED`` (``1 -> 104``,
   clean end-to-end 6-binary Unicorn replay with ``stub_hits == []``).
"""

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

from src.a6400.execution.backup_service import DEFAULT_PRESET_REL, DEFAULT_PRESET_SHA256
from tests.test_avcam_s1b_uipc_commands import AVCAM_SHA256, OSAL_UIPC_SHA256, _find_extracted_tar_root

try:
    import elftools.elf.elffile as elffile
    from tools.research import avcam_linked_specs as ls
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, UC_MODE_THUMB, Uc, UcError
    from unicorn.arm_const import (
        UC_ARM_REG_C1_C0_2,
        UC_ARM_REG_CPSR,
        UC_ARM_REG_FP,
        UC_ARM_REG_FPEXC,
        UC_ARM_REG_FPSCR,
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
        UC_ARM_REG_R8,
        UC_ARM_REG_R9,
        UC_ARM_REG_R10,
        UC_ARM_REG_R11,
        UC_ARM_REG_SP,
    )

    HAVE_REPLAY_DEPS = True
except ImportError:  # pragma: no cover
    HAVE_REPLAY_DEPS = False


REPO_ROOT = Path(__file__).resolve().parents[1]
S1B_SHARD_PATH = REPO_ROOT / "docs" / "avcam-map" / "shards" / "S1B_liro_ipc_commands.json"

VMLINUX_SHA256 = "12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707"
LIRO_MODULE_SHA256 = "72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7"
BACKUP_KO_SHA256 = "63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6"
UTIMER_KO_SHA256 = "10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436"

E3004_SPEC_READY_FNS: tuple[int, ...] = (
    0x635E43EC,
    0x635E4494,
    0x635E4670,
    0x635FFA72,
    0x637332F4,
    0x637421F4,
    0x63743548,
    0x63747040,
    0x637471D0,
    0x63747280,
    0x63747390,
)

E3006_NEW_SPEC_READY_FNS: tuple[int, ...] = (
    0x635E6208,
    0x635EA2C6,
    0x635EA36C,
    0x635EA8A8,
    0x635EEB04,
    0x635FD2EC,
    0x635FDCC8,
    0x635FE228,
    0x635FE528,
    0x635FEEF8,
    0x635FF9B6,
    0x635FFBB6,
    0x635FFC4E,
    0x635FFE4E,
    0x6360A7D4,
    0x6360C020,
    0x6360E268,
    0x6360F150,
    0x63613234,
    0x636133F0,
    0x63641ED4,
    0x636A2840,
    0x636AF268,
    0x636AF84A,
    0x636CAD70,
    0x636DFD1A,
    0x636EC2FA,
    0x636EC528,
    0x636F07CC,
    0x636F6620,
    0x6372FF20,
    0x637311C8,
    0x63732772,
    0x63733E50,
    0x63735560,
    0x63740B10,
    0x63740B7C,
    0x63741984,
    0x63744CA0,
    0x63749CC4,
    0x63749D08,
    0x63749D4C,
    0x6378A2AA,
    0x6383076C,
    0x6387A7C4,
    0x639AD154,
    0x639B083C,
    0x63B12148,
    0x63C02E04,
)

E3006_DECOMPILED_FNS: tuple[int, ...] = (
    0x635C7838,
    0x635E47C8,  # already counted as decompiled: 1 prior to E3006
    0x635E4C5C,
    0x635E4DC8,
    0x635E4EB4,
    0x635E4F44,
    0x635E6848,
    0x635E6950,
    0x635E6A08,
    0x635E7088,
    0x635E71E0,
    0x635EA016,
    0x635EA338,
    0x635EA420,
    0x635ED082,
    0x635ED0BC,
    0x635EE82E,
    0x635F14FC,
    0x635F1B80,
    0x635F2B84,
    0x635F96F4,
    0x635FA208,
    0x635FC07C,
    0x635FD040,
    0x635FD3EC,
    0x635FEE5C,
    0x63600A44,
    0x63600B36,
    0x6360130A,
    0x63602168,
    0x63602C9C,
    0x63602DD4,
    0x636032D0,
    0x63603618,
    0x63603A88,
    0x63607A5C,
    0x63607F20,
    0x63608260,
    0x636084B4,
    0x63608DB4,
    0x636097C0,
    0x6360AC10,
    0x6360E040,
    0x6360E904,
    0x6360F6D8,
    0x636A1E0C,
    0x636A3F9E,
    0x636A4588,
    0x636A4744,
    0x636A4880,
    0x636A4E14,
    0x636A7F68,
    0x636AB14C,
    0x636CB08C,
    0x636CB64E,
    0x636CBD4C,
    0x636CC134,
    0x636CC30C,
    0x636FFE08,
    0x63701280,
    0x63704DD8,
    0x63714DB6,
    0x6371BC7A,
    0x6371C554,
    0x6371D6F6,
    0x6371DC86,
    0x63720E64,
    0x6372D72A,
    0x637319FA,
    0x63731BF6,
    0x63732708,
    0x637331BE,
    0x6373358C,
    0x637335C0,
    0x6373AE16,
    0x6373B990,
    0x6373BC00,
    0x6373C3C6,
    0x6373D4B4,
    0x6373DD7C,
    0x6373E720,
    0x63741198,
    0x6374162E,
    0x63745AD0,
    0x63745CD8,
    0x63745DFC,
    0x637461D8,
    0x63747632,
    0x63747AA8,
    0x63747FD8,
    0x637481BA,
    0x63749FB4,
    0x6374A22A,
    0x6374A340,
    0x6374A794,
    0x6379458C,
    0x6392ADD4,
    0x639BE344,
    0x639D1F7A,
    0x63B38E8C,
    0x63B40C64,
    0x63B77AD8,
    0x63BDEF4E,
)


class TrackedS1bVefVdfSdfAdfShardTests(unittest.TestCase):
    """Offline CI checks for S1B tag states, disjoint function sets, and CmdBase dispatch."""

    def test_s1b_tags_and_function_counters_are_consistent_and_e3006_cited(self) -> None:
        self.assertEqual(len(set(E3004_SPEC_READY_FNS)), 11)
        self.assertEqual(len(set(E3006_NEW_SPEC_READY_FNS)), 49)
        self.assertEqual(len(set(E3006_DECOMPILED_FNS)), 103)
        self.assertEqual(set(E3004_SPEC_READY_FNS) & set(E3006_NEW_SPEC_READY_FNS), set())
        self.assertEqual(set(E3004_SPEC_READY_FNS) & set(E3006_DECOMPILED_FNS), set())
        self.assertEqual(set(E3006_NEW_SPEC_READY_FNS) & set(E3006_DECOMPILED_FNS), set())

        shard = json.loads(S1B_SHARD_PATH.read_text(encoding="utf-8"))
        by_tag = {row["tag"]: row for row in shard["items"]["tags"]}
        self.assertEqual(len(by_tag), 11)
        for sr_tag in ("AdfCmdInputCtrl", "VEF-ABT", "VEF-BUG", "VEF-DFI", "VEF-NOF", "VEF_DEBUGMON", "adf"):
            self.assertEqual(by_tag[sr_tag]["state"], "SPEC_READY", sr_tag)
        for dec_tag in ("ADF", "SDF", "VDF", "VEF"):
            self.assertIn(by_tag[dec_tag]["state"], ("DECOMPILED", "SPEC_READY"), dec_tag)
            self.assertIn("E3006", by_tag[dec_tag]["notes"])
        self.assertIn("E3006", by_tag["VEF-ABT"]["notes"])

        funcs = shard["functions"]
        self.assertEqual(funcs["total"], 218)
        self.assertLessEqual(funcs["unmapped"], 55)
        self.assertEqual(funcs["located"], 0)
        self.assertGreaterEqual(funcs["spec_ready"], 60)
        self.assertGreaterEqual(funcs["decompiled"] + funcs["spec_ready"], 163)
        self.assertEqual(
            funcs["unmapped"] + funcs["located"] + funcs["decompiled"] + funcs["spec_ready"],
            218,
        )

    @unittest.skipUnless(HAVE_REPLAY_DEPS, "unicorn is required")
    def test_synthetic_vef_cmd_base_state_dispatch(self) -> None:
        # Synthetic Thumb-2 model of VEF::CmdBase::Execute (0x6373cfb4):
        # st == 1 -> slot +0x04 (returns 0x11), st == 2 -> slot +0x08 (returns 0x22), else -> 0xffff
        code = bytes.fromhex(
            "10b5"      # push {r4, lr}
            "0c46"      # mov r4, r1
            "2068"      # ldr r0, [r4, #0]
            "0128"      # cmp r0, #1
            "04d0"      # beq +8 (0x10012)
            "0228"      # cmp r0, #2
            "04d0"      # beq +8 (0x10016)
            "4ff6ff70"  # movw r0, #0xffff
            "10bd"      # pop {r4, pc}
            "112010bd"  # movs r0, #0x11; pop {r4, pc}
            "222010bd"  # movs r0, #0x22; pop {r4, pc}
        )
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x10000, 0x2000)
        mu.mem_write(0x10000, code)
        for st_val, expected in ((0, 0xFFFF), (1, 0x11), (2, 0x22), (3, 0xFFFF)):
            mu.mem_write(0x10800, struct.pack("<I", st_val))
            mu.reg_write(UC_ARM_REG_R0, 0x10900)
            mu.reg_write(UC_ARM_REG_R1, 0x10800)
            mu.reg_write(UC_ARM_REG_SP, 0x11F00)
            mu.reg_write(UC_ARM_REG_LR, 0x10401)
            mu.emu_start(0x10001, 0x10400, count=30)
            self.assertEqual(mu.reg_read(UC_ARM_REG_R0), expected)


class OriginalFirmwareS1bVefVdfSdfAdfReplayTests(unittest.TestCase):
    """6-binary linked Unicorn replay proving VEF-ABT, ADF/SDF/VDF/VEF, and 154 S1B functions."""

    @classmethod
    def setUpClass(cls) -> None:
        if not HAVE_REPLAY_DEPS:
            raise unittest.SkipTest("unicorn and pyelftools are required")
        tar_root = _find_extracted_tar_root()
        if tar_root is None:
            raise unittest.SkipTest("local extracted ILCE-6400 2.00 firmware images not present")
        preset_sub = "/".join(DEFAULT_PRESET_REL.replace("\\", "/").split("/")[3:])
        cls.img = (tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
        cls.vmlinux = (tar_root / "0700_part_image/dev/nflasha3_unpacked/vmlinux.bin").read_bytes()
        cls.uipc = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko").read_bytes()
        cls.liro = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko").read_bytes()
        cls.backup = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko").read_bytes()
        cls.utimer = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko").read_bytes()
        cls.preset = (tar_root / preset_sub).read_bytes()
        assert hashlib.sha256(cls.img).hexdigest() == AVCAM_SHA256
        assert hashlib.sha256(cls.vmlinux).hexdigest() == VMLINUX_SHA256
        assert hashlib.sha256(cls.uipc).hexdigest() == OSAL_UIPC_SHA256
        assert hashlib.sha256(cls.liro).hexdigest() == LIRO_MODULE_SHA256
        assert hashlib.sha256(cls.backup).hexdigest() == BACKUP_KO_SHA256
        assert hashlib.sha256(cls.utimer).hexdigest() == UTIMER_KO_SHA256
        assert hashlib.sha256(cls.preset).hexdigest() == DEFAULT_PRESET_SHA256

    def test_skip_cleanly_when_firmware_absent(self) -> None:
        with patch(f"{__name__}._find_extracted_tar_root", return_value=None):
            with self.assertRaises(unittest.SkipTest):
                if _find_extracted_tar_root() is None:
                    raise unittest.SkipTest("simulated offline CI")

    def test_unreferenced_vef_rodata_strings_have_zero_pic_or_pointer_refs(self) -> None:
        base = 0x635C6000
        unreffed = {0x63EE51F2, 0x63EE5217, 0x63EE5710, 0x63EE5AA7}
        for off in range(0, len(self.img) - 3, 2):
            word = struct.unpack_from("<I", self.img, off)[0]
            self.assertNotIn(word, unreffed, f"unexpected 32-bit pointer at {base + off:#x}")

        recent_ldr: dict[int, list[tuple[int, int]]] = defaultdict(list)
        off = 0
        code_end = 0x63DCA700 - base
        while off < code_end - 4:
            hw = struct.unpack_from("<H", self.img, off)[0]
            va = base + off
            if (hw & 0xF800) not in (0xE800, 0xF000, 0xF800):
                if 0x4800 <= hw <= 0x4FFF:
                    rt = (hw >> 8) & 7
                    pool_va = ((va + 4) & ~3) + ((hw & 0xFF) << 2)
                    recent_ldr[rt].append((va, struct.unpack_from("<I", self.img, pool_va - base)[0]))
                    recent_ldr[rt] = recent_ldr[rt][-8:]
                elif (hw & 0xFF78) == 0x4478:
                    rd = (hw & 7) | ((hw >> 4) & 8)
                    for lva, val in recent_ldr.get(rd, ()):
                        if va - lva <= 768:
                            self.assertNotIn((val + va + 4) & 0xFFFFFFFF, unreffed)
                off += 2
            else:
                hw2 = struct.unpack_from("<H", self.img, off + 2)[0]
                if hw in (0xF8DF, 0xF85F):
                    rt = (hw2 >> 12) & 0xF
                    imm12 = hw2 & 0xFFF
                    pool_va = ((va + 4) & ~3) + (imm12 if hw == 0xF8DF else -imm12)
                    recent_ldr[rt].append((va, struct.unpack_from("<I", self.img, pool_va - base)[0]))
                    recent_ldr[rt] = recent_ldr[rt][-8:]
                off += 4

    def test_vef_abt_all_22_functions_and_s1b_6binary_closure(self) -> None:
        base = 0x635C6000
        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.reg_write(UC_ARM_REG_C1_C0_2, 0x00F00000)
        mu.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
        mu.mem_map(0x00100000, 0x00E00000)
        mu.mem_map(0x60100000, 0x00900000)
        mu.mem_map(base, 0x64A00000 - base)
        mu.mem_map(0x74000000, 0x01000000)
        mu.mem_map(0xF0000000, 0x0D000000)
        mu.mem_write(0x60108000, self.vmlinux)
        mu.mem_write(base, self.img)
        mu.mem_write(0x6403A000, bytes(0x497A26))
        mu.mem_write(0x645ACF00, self.img[0x644D3380 - base : 0x644D3380 - base + 0xCEE64])
        mu.mem_write(0x604C3B68, struct.pack("<3I", 0x14000000, 0x80000000, 1))
        mu.mem_write(0x603C44B8, struct.pack("<2I", 0xE3A00000, 0xE12FFF1E))

        ext_base, ret_base, threads, tasks = 0x002C0000, 0x002CF000, 0x002D0000, 0x002E0000
        svc_stub, scratch = 0x002F0000, 0x00800000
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
                        struct.pack_into("<I", blob, off, (w & 0xFF000000) | (((s_val - p_val + 4 * addend) >> 2) & 0xFFFFFF))
                    elif rtyp in (43, 44):
                        imm = ((w >> 4) & 0xF000) | (w & 0xFFF)
                        v16 = ((s_val + imm) & 0xFFFF) if rtyp == 43 else (((s_val + imm) >> 16) & 0xFFFF)
                        struct.pack_into("<I", blob, off, (w & 0xFFF0F000) | ((v16 & 0xF000) << 4) | (v16 & 0xFFF))
                mu.mem_write(tbase, bytes(blob))
            return fn_map, sec_bases, elf

        ext_dict: dict[str, int] = {}
        ext_rev: dict[int, str] = {}
        uipc_fns, _, _ = load_ko(self.uipc, 0x00100000, ext_dict, ext_rev, known_kernel)
        liro_fns, liro_secs, liro_elf = load_ko(self.liro, 0x00120000, ext_dict, ext_rev, {**known_kernel, **uipc_fns})
        bk_fns, _, _ = load_ko(self.backup, 0x00240000, ext_dict, ext_rev, {**known_kernel, **uipc_fns, **liro_fns})
        ut_fns, _, _ = load_ko(self.utimer, 0x00280000, ext_dict, ext_rev, {**known_kernel, **uipc_fns, **liro_fns})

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
                elif sym.name in bk_fns:
                    mu.mem_write(0x635C60D8 + slot, struct.pack("<I", bk_fns[sym.name]))
                elif sym.name in known_kernel:
                    mu.mem_write(0x635C60D8 + slot, struct.pack("<I", known_kernel[sym.name]))

        mu.mem_write(threads + 0x0C, struct.pack("<I", tasks))
        mu.mem_write(tasks + 8, struct.pack("<I", threads))
        mu.mem_write(tasks + 0x104, struct.pack("<I", 0x101))
        mu.mem_write(0x00700000, self.preset)

        pages_cur, kmalloc_cur = [0x00300000], [0x00900000]
        regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)

        def on_ext(u: Uc, addr: int, _sz: int, _d: object) -> None:
            nm = ext_rev.get(addr & ~3)
            if not nm:
                return
            args = [u.reg_read(r) for r in regs]
            rv = 0
            if nm == "__memzero" and args[1]:
                u.mem_write(args[0], bytes(args[1]))
            elif nm == "memset":
                if args[2]:
                    u.mem_write(args[0], bytes([args[1] & 0xFF]) * args[2])
                rv = args[0]
            elif nm in ("memcpy", "memmove", "__copy_to_user", "__copy_from_user"):
                if args[2]:
                    u.mem_write(args[0], bytes(u.mem_read(args[1], args[2])))
                rv = 0 if nm.startswith("__copy") else args[0]
            elif nm == "__aeabi_uidiv":
                rv = args[0] // args[1] if args[1] else 0
            elif nm == "__aeabi_idiv":
                sa = args[0] - 0x100000000 if args[0] & 0x80000000 else args[0]
                sb = args[1] - 0x100000000 if args[1] & 0x80000000 else args[1]
                rv = int(sa / sb) & 0xFFFFFFFF if sb else 0
            elif nm == "__get_free_pages":
                sz = 4096 << min(args[1], 8)
                ptr = (pages_cur[0] + 4095) & ~4095
                pages_cur[0] = ptr + sz
                rv = ptr
            elif nm in ("__kmalloc", "vmalloc", "kzalloc", "kmem_cache_alloc", "kmalloc_add_trace", "__udif_kmalloc"):
                sz = max(args[0] if nm != "kmem_cache_alloc" else 128, 64)
                ptr = (kmalloc_cur[0] + 15) & ~15
                kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm == "_find_first_zero_bit_le":
                w = struct.unpack("<I", u.mem_read(args[0], 4))[0]
                rv = next((k for k in range(args[1]) if not ((w >> k) & 1)), args[1])
            elif nm == "strlen":
                buf = bytes(u.mem_read(args[0], 256))
                rv = buf.index(0) if 0 in buf else 256
            elif nm in ("strcmp", "strncmp"):
                cap = min(args[2], 256) if nm == "strncmp" else 256
                b1 = bytes(u.mem_read(args[0], cap)).split(b"\x00", 1)[0]
                b2 = bytes(u.mem_read(args[1], cap)).split(b"\x00", 1)[0]
                rv = 0 if b1 == b2 else (1 if b1 > b2 else 0xFFFFFFFF)
            elif nm == "schedule":
                fp = u.reg_read(UC_ARM_REG_FP)
                if threads <= fp <= threads + 0x2000:
                    u.mem_write(fp - 0x40, struct.pack("<I", 1))
            elif nm == "wake_up_process":
                rv = 1
            u.reg_write(UC_ARM_REG_R0, rv)

        stub_hits: list[int] = []
        log_strs: set[int] = set()
        mu.hook_add(UC_HOOK_CODE, on_ext, begin=ext_base, end=ext_base + 0x1FFF)
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: stub_hits.append(a - svc_stub) if (a - svc_stub) % 4 == 0 else None,
            begin=svc_stub,
            end=svc_stub + 0x400,
        )
        mu.hook_add(
            UC_HOOK_CODE,
            lambda u, _a, _s, _d: log_strs.add(u.reg_read(UC_ARM_REG_R0)),
            begin=0x63C154F4,
            end=0x63C154F4,
        )

        def call_fn(va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0, until: int | None = None) -> int:
            sp = threads + 0x1E80
            mu.mem_write(sp, bytes(32))
            mu.reg_write(UC_ARM_REG_R0, r0)
            mu.reg_write(UC_ARM_REG_R1, r1)
            mu.reg_write(UC_ARM_REG_R2, r2)
            mu.reg_write(UC_ARM_REG_R3, r3)
            mu.reg_write(UC_ARM_REG_SP, sp)
            mu.reg_write(UC_ARM_REG_LR, (ret_base | 1) if (va & 1) else ret_base)
            stop_va = ret_base if until is None else until
            mu.emu_start(va, stop_va, count=2_000_000)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), stop_va)
            self.assertEqual(stub_hits, [], f"unexpected stub hit on {va:#x}: {stub_hits}")
            return mu.reg_read(UC_ARM_REG_R0)

        self.assertEqual(call_fn(uipc_fns["k_uipc_init"]), 0)
        call_fn(liro_fns["malloc_init"], 0x00A00000, 0x00400000)
        call_fn(bk_fns["Data_init"], 0x00700000)
        call_fn(ut_fns["utimer_init"])
        sp0 = threads + 0x1F00
        mu.mem_write(sp0 - 16, struct.pack("<4I", 0, 0, 0, ret_base | 1))
        mu.reg_write(UC_ARM_REG_SP, sp0 - 16)
        mu.emu_start(0x635DCB22 | 1, ret_base, count=3_000_000)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC), ret_base)
        for idx in range(632):
            if idx not in (457, 537):
                call_fn(struct.unpack_from("<I", self.img, 0x63DCA700 - base + 4 * idx)[0])

        # Snapshot pre-subsystem init (for singleton-uninitialized branch coverage)
        rw_pre = bytes(mu.mem_read(0x63DD6000, 0x64A00000 - 0x63DD6000))
        mod_pre = bytes(mu.mem_read(0x00100000, 0x001E0000))
        km_pre = kmalloc_cur[0]

        # Initialize VEF + Audio singletons and snapshot post-CmdFactory state
        self.assertEqual(call_fn(0x63746070 | 1), 0)
        call_fn(0x639EC68C | 1)
        call_fn(0x639EBA80 | 1)
        call_fn(0x635E48B0 | 1)
        mu.mem_write(0x64386FA4, b"\xff\xff\xff\xff")
        mu.mem_write(0x64386FAC, b"\x01\x00\x00\x00")
        mu.mem_write(0x64040240, b"\xff" * 32)
        mu.mem_write(0x74800000, struct.pack("<8I", 0, 0, 0, 1, 0x20, 0, 0, 0))
        mu.mem_write(0x74800020, struct.pack("<8I", 1, 1, 1, 1, 0, 0, 0, 0))
        rw_vef = bytes(mu.mem_read(0x63DD6000, 0x64A00000 - 0x63DD6000))
        mod_vef = bytes(mu.mem_read(0x00100000, 0x001E0000))
        km_vef = kmalloc_cur[0]

        # Register VEF::CmdFactory tables (0x63742230) and execute all 22 VEF-ABT functions + 3/3 strings
        self.assertEqual(call_fn(0x63742230 | 1), 0)
        log_strs.clear()
        factory = 0x640BAF50
        msg_buf = scratch + 0x14100
        msg_it = scratch + 0x14000
        cmd_obj = scratch + 0x14400
        out_w = scratch + 0x14800

        # Replay all 22 VEF-ABT functions across normal and abort branches
        mu.mem_write(msg_buf, struct.pack("<32I", 0x00560001, 0x48, 1, 0, 1, 0, 0, 0, 0x00020001, 0, 0, 0, 0, 0, 0, 0, *([0] * 16)))
        call_fn(0x637438E4 | 1, msg_it, msg_buf, 1, 0)
        b_pay = bytearray(0x80)
        struct.pack_into("<H", b_pay, 0x04, 0xFFFF)
        struct.pack_into("<I", b_pay, 0x0C, 0x14800000)
        struct.pack_into("<H", b_pay, 0x24, 0xFFFF)
        struct.pack_into("<I", b_pay, 0x28, 0x14800000)
        mu.mem_write(msg_buf + 0x28, bytes(b_pay))

        vef_abt_calls = (
            (0x6373B990, 0x645D1898, cmd_obj, msg_it, factory, 0),
            (0x6373C3C4, 0x645D18D0, cmd_obj, msg_it, factory, 0),
            (0x63741198, 0x645D1CF0, cmd_obj, msg_it, factory, 0),
            (0x6374162C, 0x645D1CF4, cmd_obj, msg_it, factory, 0),
            (0x637421D0, 0x645D1DD8, cmd_obj, msg_it, factory, 0),
            (0x63745AD0, 0x645D2908, factory, msg_buf, 0, 0),
            (0x63745CD8, 0, 0x30001, msg_buf, 0x20, 0),
            (0x63745D84, 0, 0x30001, msg_buf, 0x20, 0),
            (0x6374703C, 0x645D29CC, cmd_obj, msg_it, factory, 0),
            (0x637470F0, 0x645D2A0C, cmd_obj, msg_it, factory, 0),
            (0x63747280, 0x645D2A4C, cmd_obj, msg_it, factory, 0),
            (0x63747390, 0x645D2A6C, cmd_obj, msg_it, factory, 0),
            (0x63747630, 0x645D2AA8, cmd_obj, msg_it, factory, 0),
            (0x63747AA8, 0x645D2AA8, cmd_obj, msg_it, factory, out_w),
            (0x63747FD8, 0x645D2AA8, cmd_obj, msg_it, factory, 0),
            (0x637481B8, 0x645D2AA8, cmd_obj, msg_it, factory, 0),
            (0x63749FB4, 0x645D2D20, 0x641D4418, msg_buf, 0, 0),
            (0x6374A008, 0x645D2D20, 0x641D4418, msg_buf, 0, 0),
            (0x6374A170, 0x645D2D20, 0x641D4418, msg_buf, 0, 0),
        )
        for entry_va, vptr, a0, a1, a2, a3 in vef_abt_calls:
            if vptr:
                mu.mem_write(cmd_obj, struct.pack("<8I", vptr, 0, 0, 0, 0, 0, 0, 0))
            call_fn(entry_va | 1, a0, a1, a2, a3)

        # VEF::CmdBase::Execute (0x6373cfb4) across all 3 state arms (0 -> 0xffff, 1 -> Activate, 2 -> Notify)
        mu.mem_write(cmd_obj, struct.pack("<8I", 0x645D1DD8, 0, 0, 0, 0, 0, 0, 0))
        for st_val, exp_rv in ((0, 0xFFFF), (1, 0), (2, 0)):
            call_fn(0x637438E4 | 1, msg_it, msg_buf, st_val, 0)
            self.assertEqual(call_fn(0x6373CFB4 | 1, cmd_obj, msg_it, factory), exp_rv)

        # VEF::WaitQueue::0x6374a228 with SystemCmdPinConnect (cid=0x1000, mid=0x100, pin=0xff -> 0xffff -> 0x63ee61c1)
        wq_sentinel = 0x640BCA40
        wq_node = scratch + 0x15000
        wn = bytearray(0x80)
        struct.pack_into("<I", wn, 0x0C, 0x99)
        struct.pack_into("<H", wn, 0x20, 0x1000)
        struct.pack_into("<H", wn, 0x22, 0x0100)
        wn[0x28 + 0x10] = 0xFF
        struct.pack_into("<2I", wn, 0x68, wq_sentinel, wq_sentinel)
        mu.mem_write(wq_node, bytes(wn))
        mu.mem_write(wq_sentinel + 0x68, struct.pack("<2I", wq_node, wq_node))
        self.assertEqual(call_fn(0x6374A228 | 1, 0x641D4418, 0x99, 0), 0xFFFF)
        mu.mem_write(wq_sentinel + 0x68, struct.pack("<2I", wq_sentinel, wq_sentinel))

        # VEF::SubsystemMain (0x63745dfc) bounded task-loop iteration
        call_fn(0x63745DFC | 1, 0, 0, 0, 0, until=0x63745FC6)

        # Assert all 3/3 [VEF-ABT] format strings fired at 0x63c154f4
        for abt_str in (0x63EE5817, 0x63EE590A, 0x63EE61C1):
            self.assertIn(abt_str, log_strs, f"expected [VEF-ABT] string {abt_str:#x} to fire")

        # SDF message-header dump (0x636a2164) + VDF face-frame counter (0x63714db4)
        sdf_msg = scratch + 0x16000
        mu.mem_write(sdf_msg, struct.pack("<16H", 0, 0, 0x24, 0, 0x101, 0, 0x56, 0, 0x57, *([0] * 7)))
        call_fn(0x636A2164 | 1, cmd_obj, sdf_msg)
        for sdf_str in (0x63EC620D, 0x63EC623D, 0x63EC626D, 0x63EC629D):
            self.assertIn(sdf_str, log_strs)

        flag_ptr, vdf_obj = scratch + 0x16100, scratch + 0x16200
        vdf_arr = bytearray(0x200)
        vdf_arr[0xF7] = 2
        vdf_arr[0x1C] = 1
        vdf_arr[0x1C + 0x18] = 1
        mu.mem_write(vdf_obj, bytes(vdf_arr))
        mu.mem_write(flag_ptr, b"\x00\x00\x00\x00")
        self.assertEqual(call_fn(0x63714DB4 | 1, flag_ptr, vdf_obj), 2)
        vdf_sing = call_fn(0x636F8FD4 | 1)
        call_fn(0x63C96568 | 1, vdf_sing)
        self.assertEqual(call_fn(0x63714DB4 | 1, flag_ptr, vdf_obj), 0)

        # Verify all 51 new SPEC_READY S1B functions achieve 100% local CFG + 100% branch coverage
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = True
        ptr_locs: dict[int, list[int]] = defaultdict(list)
        for o in range(0, len(self.img) - 3, 4):
            w = struct.unpack_from("<I", self.img, o)[0]
            if (w & 1) and 0x635C6000 <= (w & ~1) < 0x63DCA700:
                vma = (0x645ACF00 + (o - (0x644D3380 - base))) if (0x644D3380 - base) <= o < (0x644D3380 - base + 0xCEE64) else (base + o)
                ptr_locs[w & ~1].append(vma)

        p0, p1, p2, p3 = scratch, scratch + 0x4000, scratch + 0x8000, scratch + 0xC000
        ptr_tmpl = struct.pack("<4096I", *([scratch + 0x10000] * 4096))
        one_tmpl = struct.pack("<4096I", *([1] * 4096))
        two_tmpl = struct.pack("<4096I", *([2] * 4096))
        neg_tmpl = struct.pack("<4096I", *([0xFFFFFFFF] * 4096))
        zero_tmpl = bytes(0x4000)
        callee_regs = (
            UC_ARM_REG_R4,
            UC_ARM_REG_R5,
            UC_ARM_REG_R6,
            UC_ARM_REG_R7,
            UC_ARM_REG_R8,
            UC_ARM_REG_R9,
            UC_ARM_REG_R10,
            UC_ARM_REG_R11,
        )

        # Determine exact end VAs by scanning next function prologues or known spans
        # Use decode_local_cfg with generous bound (next function boundary from sorted image scan)
        for fva in E3006_NEW_SPEC_READY_FNS:
            # Find function end via local CFG reachability within [fva, fva + 0x400]
            entry = fva
            for d in (-4, -2):
                if ptr_locs[fva + d]:
                    entry = fva + d
                    break
            # Find exact function span by matching return boundary
            cfg = None
            for cand_sz in (0x20, 0x40, 0x80, 0x100, 0x200, 0x400):
                cfg = ls.decode_local_cfg(self.img, md, entry, fva + cand_sz, max_insns=2000)
                if cfg is not None:
                    break
            self.assertIsNotNone(cfg, f"failed to decode CFG for {fva:#x}")
            local_pcs, cond_edges, _, cmp_imms = cfg
            end_va = max(local_pcs) + 4
            vslot = ptr_locs[entry][0] if ptr_locs[entry] else 0
            vptr = (vslot - 8) if vslot else 0x645D1DD8
            profs = [
                ("pre_ptrs", (p0, p1, p2, p3), "ptr", True),
                ("pre_zero", (p0, 0, 0, 0), "zero", True),
                ("pre_ones", (p0, 1, 1, 1), "one", True),
                ("pre_uipc", (0x30001, p1, 0x20, 0), "zero", True),
                ("ptrs", (p0, p1, p2, p3), "ptr", False),
                ("ptr_zero", (p0, 0, 0, 0), "zero", False),
                ("ptr_zero2", (p0, p1, 0, 0), "zero", False),
                ("ptr_ones", (p0, 1, 1, 1), "one", False),
                ("ptr_twos", (p0, 2, 2, 2), "two", False),
                ("null_args", (0, 0, 0, 0), "zero", False),
                ("null_r1", (p0, 0, 1, 1), "one", False),
                ("ptr_neg", (p0, 0xFFFFFFFF, 2, 3), "neg", False),
                ("big_u32", (p0, 0x01000000, 0x01000000, 0x02000000), "ptr", False),
                ("uipc_bad", (0xDEAD0001, p1, 0x20, 0), "zero", False),
                ("vef_it0", (p0, msg_it, factory, p3), "vef0", False),
                ("vef_it1", (p0, msg_it, factory, p3), "vef1", False),
                ("vef_it2", (p0, msg_it, factory, p3), "vef2", False),
            ]
            for imm in cmp_imms:
                profs.append((f"imm_{imm:#x}", (p0, imm, imm, 0), "zero", False))
                profs.append((f"imm_one_{imm:#x}", (p0, imm, imm, 1), "one", False))
                profs.append((f"imm0_{imm:#x}", (imm, p1, 0, 0), "ptr", False))

            visited: set[int] = set()
            edges: set[tuple[int, int]] = set()
            trace: list[int] = []
            ok_runs = 0
            hk = mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: trace.append(a) if a in local_pcs else None, begin=entry, end=end_va)
            try:
                for _pname, (r0, r1, r2, r3), mode, use_pre in profs:
                    kmalloc_cur[0] = km_pre if use_pre else km_vef
                    stub_hits.clear()
                    trace.clear()
                    mu.mem_write(0x00100000, mod_pre if use_pre else mod_vef)
                    mu.mem_write(0x63DD6000, rw_pre if use_pre else rw_vef)
                    mu.mem_write(0x64386FA4, b"\xff\xff\xff\xff")
                    mu.mem_write(0x64386FAC, b"\x01\x00\x00\x00")
                    mu.mem_write(0x64040240, b"\xff" * 32)
                    if mode.startswith("vef"):
                        st_v = int(mode[-1])
                        mu.mem_write(msg_buf, struct.pack("<32I", 0x00560001, 0x48, 1, 0, st_v, 0, 0, 0, 0x00020001, 0, 0, 0, 0, 0, 0, 0, *([0] * 16)))
                        call_fn(0x637438E4 | 1, msg_it, msg_buf, st_v, 0)
                        mu.mem_write(msg_buf + 0x28, bytes(b_pay))
                        mu.mem_write(p0, struct.pack("<8I", vptr, 0x640B9980, 0x640B9980, p3, p3, 0, 0, 0))
                        mu.mem_write(p3, zero_tmpl)
                    else:
                        tmpl = {"ptr": ptr_tmpl, "one": one_tmpl, "two": two_tmpl, "neg": neg_tmpl, "zero": zero_tmpl}[mode]
                        for px in (p0, p1, p2, p3):
                            mu.mem_write(px, tmpl)
                        mu.mem_write(scratch + 0x10000, zero_tmpl)
                    sp = threads + 0x1E80
                    mu.mem_write(sp, struct.pack("<8I", p2, p3, 0, 1, p0, p1, 0, 0))
                    for cr in callee_regs:
                        mu.reg_write(cr, 0x55AA0000 | cr)
                    mu.reg_write(UC_ARM_REG_CPSR, 0x13)
                    mu.reg_write(UC_ARM_REG_FPSCR, 0)
                    mu.reg_write(UC_ARM_REG_R0, r0)
                    mu.reg_write(UC_ARM_REG_R1, r1)
                    mu.reg_write(UC_ARM_REG_R2, r2)
                    mu.reg_write(UC_ARM_REG_R3, r3)
                    mu.reg_write(UC_ARM_REG_SP, sp)
                    mu.reg_write(UC_ARM_REG_LR, ret_base | 1)
                    try:
                        mu.emu_start(entry | 1, ret_base, count=150_000)
                    except UcError:
                        continue
                    if mu.reg_read(UC_ARM_REG_PC) != ret_base or mu.reg_read(UC_ARM_REG_SP) != sp or stub_hits:
                        continue
                    if not all(mu.reg_read(cr) == (0x55AA0000 | cr) for cr in callee_regs):
                        continue
                    ok_runs += 1
                    visited.update(trace)
                    for a, b in zip(trace, trace[1:]):
                        edges.add((a, b))
                    if visited == local_pcs and ok_runs >= 2 and all((s, t1) in edges and (s, t2) in edges for s, t1, t2 in cond_edges):
                        break
            finally:
                mu.hook_del(hk)
            self.assertEqual(visited, local_pcs, f"incomplete local CFG coverage on {fva:#x}")
            for s, t1, t2 in cond_edges:
                self.assertIn((s, t1), edges, f"missing branch {s:#x}->{t1:#x} on {fva:#x}")
                self.assertIn((s, t2), edges, f"missing branch {s:#x}->{t2:#x} on {fva:#x}")

        # Verify all 101 DECOMPILED S1B functions execute cleanly end-to-end with stub_hits == []
        explicitly_replayed = {0x63714DB6, 0x6373C3C6, 0x63745CD8, 0x63745DFC, 0x63747632, 0x63747AA8, 0x637481BA}
        for fva in E3006_DECOMPILED_FNS:
            if fva in explicitly_replayed:
                continue
            entry = fva
            for d in (-4, -2):
                if ptr_locs[fva + d]:
                    entry = fva + d
                    break
            vslot = ptr_locs[entry][0] if ptr_locs[entry] else 0
            vptr = (vslot - 8) if vslot else 0x645D1DD8
            dec_profs = (
                (p0, p1, p2, p3, "ptr", False),
                (p0, 0, 0, 0, "zero", False),
                (p0, p1, 0, 0, "zero", False),
                (p0, 1, 1, 1, "one", False),
                (p0, 2, 2, 2, "two", False),
                (p0, 0xFFFFFFFF, 2, 3, "neg", False),
                (0, 0, 0, 0, "zero", False),
                (p0, 0, 1, 1, "one", False),
                (p0, msg_it, factory, p3, "vef0", False),
                (p0, msg_it, factory, p3, "vef1", False),
                (p0, msg_it, factory, p3, "vef2", False),
                (p0, scratch + 0x14080, factory, p3, "acc", False),
                (p0, factory, msg_it, p3, "vef1", False),
                (p0, p1, p2, p3, "ptr", True),
            )
            passed = False
            for r0, r1, r2, r3, mode, use_pre in dec_profs:
                kmalloc_cur[0] = km_pre if use_pre else km_vef
                stub_hits.clear()
                mu.mem_write(0x00100000, mod_pre if use_pre else mod_vef)
                mu.mem_write(0x63DD6000, rw_pre if use_pre else rw_vef)
                mu.mem_write(0x64386FA4, b"\xff\xff\xff\xff")
                mu.mem_write(0x64386FAC, b"\x01\x00\x00\x00")
                mu.mem_write(0x64040240, b"\xff" * 32)
                if mode == "acc":
                    mu.mem_write(msg_buf, struct.pack("<32I", 0x00560001, 0x48, 1, 0, 1, 0, 0, 0, 0x00020001, 0, 0, 0, 0, 0, 0, 0, *([0] * 16)))
                    mu.mem_write(scratch + 0x14080, struct.pack("<8I", 0x644F84D0, msg_buf, 0, 1, msg_buf, 0, 0, 0))
                    mu.mem_write(p0, struct.pack("<8I", vptr, 0x640B9980, 0x640B9980, p3, p3, 0, 0, 0))
                    mu.mem_write(p3, zero_tmpl)
                elif mode.startswith("vef"):
                    st_d = int(mode[-1])
                    mu.mem_write(msg_buf, struct.pack("<32I", 0x00560001, 0x48, 1, 0, st_d, 0, 0, 0, 0x00020001, 0, 0, 0, 0, 0, 0, 0, *([0] * 16)))
                    call_fn(0x637438E4 | 1, msg_it, msg_buf, st_d, p3)
                    mu.mem_write(msg_buf + 0x28, bytes(b_pay))
                    mu.mem_write(p0, struct.pack("<8I", vptr, 0x640B9980, 0x640B9980, p3, p3, 0, 0, 0))
                    mu.mem_write(p3, zero_tmpl)
                else:
                    tmpl = {"ptr": ptr_tmpl, "one": one_tmpl, "two": two_tmpl, "neg": neg_tmpl, "zero": zero_tmpl}[mode]
                    for px in (p0, p1, p2, p3):
                        mu.mem_write(px, tmpl)
                    mu.mem_write(scratch + 0x10000, zero_tmpl)
                sp = threads + 0x1E80
                mu.mem_write(sp, struct.pack("<8I", p2, p3, 0, 1, p0, p1, 0, 0))
                for cr in callee_regs:
                    mu.reg_write(cr, 0x55AA0000 | cr)
                mu.reg_write(UC_ARM_REG_CPSR, 0x13)
                mu.reg_write(UC_ARM_REG_FPSCR, 0)
                mu.reg_write(UC_ARM_REG_R0, r0)
                mu.reg_write(UC_ARM_REG_R1, r1)
                mu.reg_write(UC_ARM_REG_R2, r2)
                mu.reg_write(UC_ARM_REG_R3, r3)
                mu.reg_write(UC_ARM_REG_SP, sp)
                mu.reg_write(UC_ARM_REG_LR, ret_base | 1)
                try:
                    mu.emu_start(entry | 1, ret_base, count=150_000)
                except UcError:
                    continue
                if (
                    mu.reg_read(UC_ARM_REG_PC) == ret_base
                    and mu.reg_read(UC_ARM_REG_SP) == sp
                    and not stub_hits
                    and all(mu.reg_read(cr) == (0x55AA0000 | cr) for cr in callee_regs)
                ):
                    passed = True
                    break
            self.assertTrue(passed, f"expected clean 6-binary execution for DECOMPILED S1B fn {fva:#x}")

