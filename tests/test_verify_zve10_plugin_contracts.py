"""Unit tests for tools.research.verify_zve10_plugin_contracts using synthetic fixtures."""

import struct
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

from tools.research import verify_zve10_plugin_contracts as vzc


def _make_minimal_arm_elf(e_flags: int) -> bytes:
    """Build a minimal 52-byte ELF32 ARM ET_DYN header with given e_flags."""
    e_ident = b"\x7fELF\x01\x01\x01" + b"\x00" * 9
    return e_ident + struct.pack(
        "<HHIIIIIHHHHHH",
        3,          # e_type = ET_DYN
        40,         # e_machine = EM_ARM
        1,          # e_version
        0,          # e_entry
        0,          # e_phoff
        0,          # e_shoff
        e_flags,    # e_flags
        52,         # e_ehsize
        32,         # e_phentsize
        0,          # e_phnum
        40,         # e_shentsize
        0,          # e_shnum
        0,          # e_shstrndx
    )


class TestVerifyZve10PluginContracts(unittest.TestCase):
    def test_scan_literal_pool_u32(self) -> None:
        buf = struct.pack(
            "<6I",
            0x00000000,
            0xF3445300,
            0xF3445100,
            0xF3445300,
            0xF3445400,
            0xDEADBEEF,
        )
        res = vzc.scan_literal_pool_u32(
            buf,
            0x635C6000,
            (0xF3445300, 0xF3445400),
            0xF3445000,
            0xF3445FFF,
        )
        self.assertEqual(res["exact_hits"]["0xF3445300"]["count"], 2)
        self.assertEqual(res["exact_hits"]["0xF3445300"]["first_vma"], "0x635C6004")
        self.assertEqual(res["exact_hits"]["0xF3445300"]["stride"], "0x8")
        self.assertEqual(res["exact_hits"]["0xF3445400"]["count"], 1)
        self.assertEqual(
            res["distinct_in_range"],
            ["0xF3445100", "0xF3445300", "0xF3445400"],
        )

    def test_verify_vma_slot_table(self) -> None:
        buf = bytearray(32)
        struct.pack_into("<I", buf, 4, 0x63775281)
        struct.pack_into("<I", buf, 12, 0x11111111)
        res = vzc.verify_vma_slot_table(
            bytes(buf),
            0x64587260,
            (("MATCH", 0x64587264, 0x63775281), ("MISS", 0x6458726C, 0x637760E1)),
        )
        self.assertEqual(res["matched"], 1)
        self.assertEqual(res["total"], 2)
        self.assertTrue(res["slots"][0]["match"])
        self.assertFalse(res["slots"][1]["match"])

    def test_find_ascii_strings(self) -> None:
        buf = b"\x00\x00SplitEEController\x00RdcW0\x00"
        res = vzc.find_ascii_strings(buf, 0x635C6000, (b"SplitEEController", b"Missing"))
        self.assertEqual(res["SplitEEController"], "0x635C6002")
        self.assertIsNone(res["Missing"])

    def test_check_audio_bins_and_view_libs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            snd = root / "avsystemsound"
            snd.mkdir()
            (snd / "ok.bin").write_bytes(b"\x00" * 64)
            (snd / "Dslr_Emnt_10FPS_Kasha.bin").write_bytes(b"\x11" * 32)
            audio = vzc.check_audio_bins(snd)
            self.assertTrue(audio["all_mod32"])
            self.assertEqual(audio["total_bins"], 2)
            self.assertIn("Dslr_Emnt_10FPS_Kasha.bin", audio["sample_sha256"])

            (snd / "bad.bin").write_bytes(b"\x00" * 33)
            self.assertFalse(vzc.check_audio_bins(snd)["all_mod32"])

            lib = root / "lib"
            lib.mkdir()
            (lib / "viewUnified2.so").write_bytes(b"xxPAS_MenuListTab\x00PAS_MenuListPopup\x00")
            (lib / "viewOther.so").write_bytes(b"unrelated")
            views = vzc.check_view_menu_strings(lib)
            self.assertEqual(
                views,
                [{"file": "viewUnified2.so", "PAS_MenuListTab": True, "PAS_MenuListPopup": True}],
            )

    def test_inspect_elf_abi_soft_vs_hard_float(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            soft_p = Path(td) / "soft.elf"
            hard_p = Path(td) / "hard.elf"
            soft_p.write_bytes(_make_minimal_arm_elf(0x05000002))
            hard_p.write_bytes(_make_minimal_arm_elf(0x05000400))

            with open(soft_p, "rb") as f:
                soft = vzc.inspect_elf_abi(ELFFile(f))
            self.assertTrue(soft["is_eabi5"])
            self.assertFalse(soft["has_hard_float_flag"])

            with open(hard_p, "rb") as f:
                hard = vzc.inspect_elf_abi(ELFFile(f))
            self.assertTrue(hard["is_eabi5"])
            self.assertTrue(hard["has_hard_float_flag"])


if __name__ == "__main__":
    unittest.main()
